//! O binário `qypher` de ponta a ponta contra um servidor HTTP em loopback.
use std::{
    io::{Read, Write},
    net::TcpListener,
    process::{Command, Output},
    thread,
};

/// Responde 200 com uma página simples a qualquer pedido, sem cabeçalhos de segurança.
fn server() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            thread::spawn(move || {
                let mut stream = stream;
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf);
                let body = "<!doctype html><title>ok</title><p>ok</p>";
                let _ = write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
            });
        }
    });
    format!("http://{addr}/")
}

fn qypher(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_qypher"))
        .args(args)
        .env("NO_COLOR", "1")
        .output()
        .unwrap()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[test]
fn refuses_without_authorization_or_private_consent() {
    let url = server();
    let denied = qypher(&["scan", &url, "--private"]);
    assert_eq!(denied.status.code(), Some(1));
    assert!(
        stderr(&denied).contains("--authorized"),
        "{}",
        stderr(&denied)
    );
    let private = qypher(&["scan", &url, "--authorized"]);
    assert_eq!(private.status.code(), Some(1));
    assert!(
        stderr(&private).contains("--private"),
        "{}",
        stderr(&private)
    );
    let budget = qypher(&[
        "scan",
        &url,
        "--authorized",
        "--private",
        "--max-requests",
        "251",
    ]);
    assert_eq!(budget.status.code(), Some(1));
}

#[test]
fn scans_writes_reports_and_maps_exit_codes() {
    let url = server();
    let dir = std::env::temp_dir().join(format!("qypher-cli-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir(&dir).unwrap();
    let sarif = dir.join("r.sarif");
    let html = dir.join("r.html");
    let ok = qypher(&[
        "scan",
        &url,
        "--authorized",
        "--private",
        "--json",
        "-",
        "--sarif",
        sarif.to_str().unwrap(),
        "--html",
        html.to_str().unwrap(),
        "--fail-on",
        "none",
    ]);
    assert_eq!(ok.status.code(), Some(0), "{}", stderr(&ok));
    let report: serde_json::Value = serde_json::from_slice(&ok.stdout).unwrap();
    assert_eq!(report["scan"]["status"], "completed");
    assert_eq!(report["redacted"], true);
    assert!(
        !String::from_utf8_lossy(&ok.stdout).contains("127.0.0.1"),
        "URLs ocultadas por padrão"
    );
    // Com o JSON no stdout, o resumo só vai ao stderr se ele for um terminal; aqui é um pipe.
    assert!(
        !stderr(&ok).contains("Resumo:"),
        "stderr redirecionado não recebe o resumo com --json -"
    );
    let parsed: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&sarif).unwrap()).unwrap();
    assert_eq!(parsed["version"], "2.1.0");
    assert!(std::fs::read_to_string(&html)
        .unwrap()
        .contains("<!doctype html>"));

    // Página sem cabeçalhos de segurança gera achados baixos/médios: --fail-on low sai com 2.
    let strict = qypher(&[
        "scan",
        &url,
        "--authorized",
        "--private",
        "--fail-on",
        "low",
    ]);
    assert_eq!(strict.status.code(), Some(2), "{}", stderr(&strict));
    assert!(String::from_utf8_lossy(&strict.stdout).contains("Resumo:"));

    // Nunca sobrescreve: recusa antes de enviar qualquer requisição.
    let before = std::fs::read(&sarif).unwrap();
    let again = qypher(&[
        "scan",
        &url,
        "--authorized",
        "--private",
        "--sarif",
        sarif.to_str().unwrap(),
    ]);
    assert_eq!(again.status.code(), Some(1));
    assert!(stderr(&again).contains("já existe"));
    assert_eq!(std::fs::read(&sarif).unwrap(), before);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn auditar_runs_the_full_audit_and_writes_the_client_pdf() {
    let url = server();
    let dir = std::env::temp_dir().join(format!("qypher-cliente-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir(&dir).unwrap();
    let pdf = dir.join("cliente.pdf");
    let json = dir.join("r.json");
    let denied = qypher(&["auditar", &url, "--private"]);
    assert_eq!(
        denied.status.code(),
        Some(1),
        "autorização nunca é presumida"
    );
    let ok = qypher(&[
        "auditar",
        &url,
        "--authorized",
        "--private",
        "--cliente",
        pdf.to_str().unwrap(),
        "--por",
        "Estúdio Exemplo",
        "--json",
        json.to_str().unwrap(),
        "--fail-on",
        "none",
    ]);
    assert_eq!(ok.status.code(), Some(0), "{}", stderr(&ok));
    let report: serde_json::Value = serde_json::from_slice(&std::fs::read(&json).unwrap()).unwrap();
    let config = &report["scan"]["config"];
    assert_eq!(config["discovery"], true);
    assert_eq!(config["activeChecks"], true);
    assert_eq!(config["allowOsv"], true);
    assert_eq!(config["maxRequests"], 250);
    let improvements = report["scan"]["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["category"] == "Qualidade")
        .count();
    assert!(
        improvements > 0,
        "a página de teste não tem descrição nem viewport"
    );
    let first = std::fs::read(&pdf).unwrap();
    assert!(first.starts_with(b"%PDF"));
    // O mesmo PDF sai depois, de um relatório salvo; e nunca por cima de outro arquivo.
    let again = qypher(&[
        "view",
        json.to_str().unwrap(),
        "--cliente",
        pdf.to_str().unwrap(),
    ]);
    assert_eq!(again.status.code(), Some(1));
    assert_eq!(std::fs::read(&pdf).unwrap(), first);
    let later = dir.join("depois.pdf");
    let view = qypher(&[
        "view",
        json.to_str().unwrap(),
        "--cliente",
        later.to_str().unwrap(),
    ]);
    assert_eq!(view.status.code(), Some(0), "{}", stderr(&view));
    assert!(later.is_file());
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn help_and_version() {
    let help = qypher(&["help"]);
    assert_eq!(help.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&help.stdout).contains("qypher scan"));
    let version = qypher(&["--version"]);
    assert!(String::from_utf8_lossy(&version.stdout).starts_with("qypher "));
    assert_eq!(qypher(&["destroy"]).status.code(), Some(1));
}

#[test]
fn no_arguments_outside_a_terminal_prints_help() {
    let out = qypher(&[]);
    assert_eq!(out.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&out.stdout).contains("qypher diff"));
}

#[test]
fn saved_reports_can_be_viewed_converted_and_compared() {
    let url = server();
    let dir = std::env::temp_dir().join(format!("qypher-cli-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir(&dir).unwrap();
    let first = dir.join("antes.json");
    let second = dir.join("depois.json");
    for file in [&first, &second] {
        let out = qypher(&[
            "scan",
            &url,
            "--authorized",
            "--private",
            "--json",
            file.to_str().unwrap(),
            "--fail-on",
            "none",
        ]);
        assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
        assert!(String::from_utf8_lossy(&out.stdout).contains(file.to_str().unwrap()));
    }

    let html = dir.join("antes.html");
    let view = qypher(&[
        "ver",
        first.to_str().unwrap(),
        "--html",
        html.to_str().unwrap(),
    ]);
    assert_eq!(view.status.code(), Some(0), "{}", stderr(&view));
    let text = String::from_utf8_lossy(&view.stdout);
    assert!(
        text.contains("Resumo:") && text.contains("antes.html"),
        "{text}"
    );
    assert!(std::fs::read_to_string(&html)
        .unwrap()
        .contains("<!doctype html>"));

    // Mesmo alvo, mesma página: nada novo, achados ainda presentes. A ordem é corrigida.
    let diff = qypher(&[
        "comparar",
        second.to_str().unwrap(),
        first.to_str().unwrap(),
    ]);
    assert_eq!(diff.status.code(), Some(0), "{}", stderr(&diff));
    let text = String::from_utf8_lossy(&diff.stdout);
    assert!(
        text.contains("AINDA PRESENTES") && text.contains("0 novos"),
        "{text}"
    );
    assert!(text.contains("fora de ordem"), "{text}");

    let json = qypher(&[
        "diff",
        first.to_str().unwrap(),
        second.to_str().unwrap(),
        "--json",
        "-",
    ]);
    let parsed: serde_json::Value = serde_json::from_slice(&json.stdout).unwrap();
    assert!(parsed["new"].as_array().unwrap().is_empty());
    assert!(!parsed["persistent"].as_array().unwrap().is_empty());

    std::fs::write(dir.join("outro.json"), b"{\"gate\":{}}").unwrap();
    let wrong = qypher(&["view", dir.join("outro.json").to_str().unwrap()]);
    assert_eq!(wrong.status.code(), Some(1));
    assert!(
        stderr(&wrong).contains("não é um relatório"),
        "{}",
        stderr(&wrong)
    );
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn doctor_reports_the_environment() {
    let out = qypher(&["doctor"]);
    assert_eq!(out.status.code(), Some(0));
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        text.contains("diagnóstico") && text.contains("executável"),
        "{text}"
    );
}
