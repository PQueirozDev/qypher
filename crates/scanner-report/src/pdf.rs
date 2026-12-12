use crate::Report;
use lopdf::{
    content::{Content, Operation},
    dictionary, Document, Object, Stream,
};
use scanner_core::Severity;

// PDF base fonts with WinAnsi encoding avoid runtime fonts/network resources.
// WinAnsi (CP1252) tem reticências, aspas curvas, travessões e marcadores em 0x80–0x9F;
// símbolos fora dele viram equivalentes ASCII legíveis em vez de `?`.
pub(crate) fn ansi(text: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '\u{20AC}' => out.push(0x80),
            '\u{2026}' => out.push(0x85),
            '\u{2018}' => out.push(0x91),
            '\u{2019}' => out.push(0x92),
            '\u{201C}' => out.push(0x93),
            '\u{201D}' => out.push(0x94),
            '\u{2022}' => out.push(0x95),
            '\u{2013}' => out.push(0x96),
            '\u{2014}' => out.push(0x97),
            '\u{2122}' => out.push(0x99),
            '\u{2265}' => out.extend_from_slice(b">="),
            '\u{2264}' => out.extend_from_slice(b"<="),
            '\u{2192}' => out.extend_from_slice(b"->"),
            '\u{2190}' => out.extend_from_slice(b"<-"),
            '\u{2713}' | '\u{2714}' => out.push(b'v'),
            '\u{26A0}' => out.push(b'!'),
            _ if (c as u32) <= 255 => out.push(c as u8),
            _ => out.push(b'?'),
        }
    }
    out
}
fn wrap(text: &str, width: usize) -> Vec<String> {
    let mut lines = vec![];
    let mut line = String::new();
    for word in text.split_whitespace() {
        for part in word.chars().collect::<Vec<_>>().chunks(width) {
            let part: String = part.iter().collect();
            if line.chars().count() + part.chars().count() + 1 > width && !line.is_empty() {
                lines.push(std::mem::take(&mut line));
            }
            if !line.is_empty() {
                line.push(' ');
            }
            line.push_str(&part);
        }
    }
    if !line.is_empty() {
        lines.push(line);
    }
    lines
}

pub fn render(r: &Report) -> Result<Vec<u8>, String> {
    let mut lines: Vec<(String, bool)> = vec![];
    let mut add = |text: String, heading: bool| {
        for l in wrap(&text, 84) {
            lines.push((l, heading));
        }
        lines.push((String::new(), false));
    };
    let s = &r.scan;
    add("RELATÓRIO DE AUDITORIA DE SEGURANÇA".into(), true);
    add(r.project.name.clone(), true);
    add("1. Resumo executivo".into(), true);
    let count = |sev: Severity| {
        s.findings
            .iter()
            .filter(|f| f.severity == sev && f.status.counts())
            .count()
    };
    add(
        format!(
            "{} achado(s); {} requisição(ões); estado: {}. Crítica {} | Alta {} | Média {} | Baixa {} | Informativa {}. {}Ausência de achados não comprova segurança.",
            s.findings.len(),
            s.request_count,
            s.status.label(),
            count(Severity::Critical),
            count(Severity::High),
            count(Severity::Medium),
            count(Severity::Low),
            count(Severity::Info),
            s.risk
                .as_ref()
                .map(|r| format!("Índice de postura {} ({}/100; não é CVSS). ", r.grade, r.score))
                .unwrap_or_default()
        ),
        false,
    );
    if let Some(e) = &s.error {
        add(format!("Limite da execução: {e}"), false);
    }
    add("2. Ativo analisado".into(), true);
    add(
        format!(
            "Alvo: {} | Prefixo: {} | Início UTC: {} | Fim UTC: {} | Motor Qypher {} | Dados ocultados: {}",
            s.config.url,
            s.config.path_prefix,
            s.started_at,
            s.finished_at.as_deref().unwrap_or("em andamento"),
            s.engine_version,
            if r.redacted { "sim" } else { "não" }
        ),
        false,
    );
    let inv = &s.inventory;
    if !inv.is_empty() {
        add(
            format!(
                "Inventário: {} página(s), {} endpoint(s), {} formulário(s), {} parâmetro(s). Tecnologias: {}.",
                inv.pages.len(),
                inv.endpoints.len(),
                inv.forms.len(),
                inv.parameters.len(),
                if inv.technologies.is_empty() {
                    "nenhuma identificada".to_string()
                } else {
                    inv.technologies
                        .iter()
                        .map(|t| match &t.version {
                            Some(v) => format!("{} {v}", t.name),
                            None => t.name.clone(),
                        })
                        .collect::<Vec<_>>()
                        .join(", ")
                }
            ),
            false,
        );
    }
    add("3. Escopo e autorização".into(), true);
    add(crate::authorization_text(s), false);
    add("4. Metodologia".into(), true);
    for m in crate::methodology(s) {
        add(format!("- {m}"), false);
    }
    add("5. Achados".into(), true);
    if s.findings.is_empty() {
        add("Nenhum achado observado nesta cobertura.".into(), false);
    }
    for (i, f) in s.findings.iter().enumerate() {
        add(
            format!("{:02}. {} [{}]", i + 1, f.title, f.severity.label()),
            true,
        );
        add(
            format!(
                "ID {} | {} | {} {} | confiança {} | situação {} | {} v{}",
                f.id.chars().take(12).collect::<String>(),
                f.category,
                f.cwe,
                f.owasp,
                f.confidence.label(),
                f.status.label(),
                f.detector_id,
                f.detector_version
            ),
            false,
        );
        add(format!("URL: {}", f.location), false);
        if let Some(p) = &f.parameter {
            add(format!("Parâmetro: {p}"), false);
        }
        if let Some(c) = &f.cvss {
            add(
                format!(
                    "CVSS 3.1: {:.1} ({}) — {}",
                    c.score, c.vector, c.justification
                ),
                false,
            );
        }
        add(format!("Evidência: {}", f.evidence), false);
        add(format!("Impacto: {}", f.impact), false);
        if !f.explanation.is_empty() {
            add(format!("Explicação: {}", f.explanation), false);
        }
        add(format!("Recomendação: {}", f.recommendation), false);
        add(format!("Referências: {}", f.references.join("; ")), false);
    }
    add("6. Classificação de riscos".into(), true);
    for (cat, n) in crate::risk_table(s) {
        add(
            format!(
                "{cat}: crítica {} | alta {} | média {} | baixa {} | info {}",
                n[0], n[1], n[2], n[3], n[4]
            ),
            false,
        );
    }
    add("7. Evidências de execução".into(), true);
    for c in &s.checks {
        add(
            format!(
                "{} v{} | {} | {} | {}",
                c.detector_id,
                c.detector_version,
                c.status.label(),
                c.resource,
                c.reason
            ),
            false,
        );
    }
    let plan = crate::remediation_plan(s);
    add("8. Recomendações".into(), true);
    let mut seen = std::collections::BTreeSet::new();
    for f in &plan {
        if seen.insert(&f.recommendation) {
            add(format!("- {}", f.recommendation), false);
        }
    }
    add("9. Plano de remediação priorizado".into(), true);
    for (i, f) in plan.iter().enumerate() {
        add(
            format!(
                "{}. {} | {} | confiança {} | prazo: {}",
                i + 1,
                f.title,
                f.severity.label(),
                f.confidence.label(),
                crate::deadline(&f.severity)
            ),
            false,
        );
    }
    add("10. Limitações da avaliação".into(), true);
    for l in &r.limitations {
        add(l.clone(), false);
    }
    add(
        "Para comparar com auditorias anteriores, use qypher diff no terminal.".into(),
        false,
    );
    let mut doc = Document::with_version("1.5");
    let pages_id = doc.new_object_id();
    let regular=doc.add_object(dictionary!{"Type"=>"Font","Subtype"=>"Type1","BaseFont"=>"Helvetica","Encoding"=>"WinAnsiEncoding"});
    let bold=doc.add_object(dictionary!{"Type"=>"Font","Subtype"=>"Type1","BaseFont"=>"Helvetica-Bold","Encoding"=>"WinAnsiEncoding"});
    let body=doc.add_object(dictionary!{"Type"=>"Font","Subtype"=>"Type1","BaseFont"=>"Courier","Encoding"=>"WinAnsiEncoding"});
    let body_bold=doc.add_object(dictionary!{"Type"=>"Font","Subtype"=>"Type1","BaseFont"=>"Courier-Bold","Encoding"=>"WinAnsiEncoding"});
    let resources = doc.add_object(
        dictionary! {"Font"=>dictionary!{"F1"=>regular,"F2"=>bold,"F3"=>body,"F4"=>body_bold}},
    );
    let mut kids = vec![];
    let total = lines.len().div_ceil(43);
    for (page, chunk) in lines.chunks(43).enumerate() {
        let mut operations = vec![
            Operation::new("rg", vec![0.04.into(), 0.045.into(), 0.06.into()]),
            Operation::new("re", vec![0.into(), 760.into(), 595.into(), 82.into()]),
            Operation::new("f", vec![]),
        ];
        fn text(
            ops: &mut Vec<Operation>,
            value: &str,
            x: i64,
            y: i64,
            size: i64,
            font: &str,
            color: [f32; 3],
        ) {
            ops.push(Operation::new(
                "rg",
                color.into_iter().map(Object::Real).collect(),
            ));
            ops.push(Operation::new("BT", vec![]));
            ops.push(Operation::new(
                "Tf",
                vec![Object::Name(font.as_bytes().to_vec()), size.into()],
            ));
            ops.push(Operation::new("Td", vec![x.into(), y.into()]));
            ops.push(Operation::new(
                "Tj",
                vec![Object::string_literal(ansi(value))],
            ));
            ops.push(Operation::new("ET", vec![]));
        }
        text(
            &mut operations,
            "Qypher.",
            42,
            790,
            26,
            "F2",
            [0.93, 0.94, 0.96],
        );
        text(
            &mut operations,
            "RELATÓRIO DE SEGURANÇA",
            300,
            795,
            10,
            "F1",
            [0.62, 0.65, 0.72],
        );
        for (i, (line, heading)) in chunk.iter().enumerate() {
            text(
                &mut operations,
                line,
                42,
                730 - i as i64 * 15,
                10,
                if *heading { "F4" } else { "F3" },
                [0.09, 0.11, 0.15],
            );
        }
        text(
            &mut operations,
            &format!(
                "Qypher {}  |  Relatório sensível  |  {} / {}",
                r.scan.engine_version,
                page + 1,
                total
            ),
            42,
            34,
            9,
            "F1",
            [0.36, 0.39, 0.45],
        );
        let bytes = Content { operations }.encode().map_err(|e| e.to_string())?;
        let contents = doc.add_object(Stream::new(dictionary! {}, bytes));
        let id=doc.add_object(dictionary!{"Type"=>"Page","Parent"=>pages_id,"Contents"=>contents,"Resources"=>resources,"MediaBox"=>vec![0.into(),0.into(),595.into(),842.into()]});
        kids.push(Object::Reference(id));
    }
    doc.objects.insert(
        pages_id,
        dictionary! {"Type"=>"Pages","Kids"=>kids.clone(),"Count"=>kids.len() as i64}.into(),
    );
    let catalog = doc.add_object(dictionary! {"Type"=>"Catalog","Pages"=>pages_id});
    doc.trailer.set("Root", catalog);
    let mut output = vec![];
    doc.save_to(&mut output).map_err(|e| e.to_string())?;
    Ok(output)
}
