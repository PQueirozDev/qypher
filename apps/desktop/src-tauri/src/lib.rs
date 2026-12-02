use scanner_core::*;
use scanner_http::ScanCancellation;
use scanner_storage::Store;
use std::{
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, Ordering},
        Mutex,
    },
};
use tauri::{Emitter, Manager, State};
use tauri_plugin_dialog::DialogExt;
mod lab_commands;
pub mod native_host;
mod source_commands;

/// URL vinda da extensão (`--scan-url`), consumida uma vez pela interface.
static PENDING_SCAN_URL: Mutex<Option<String>> = Mutex::new(None);

#[tauri::command]
fn take_scan_url() -> Option<String> {
    PENDING_SCAN_URL.lock().ok().and_then(|mut v| v.take())
}

#[tauri::command]
fn browser_integration_status() -> native_host::IntegrationStatus {
    native_host::status()
}

#[tauri::command]
fn set_browser_integration(enabled: bool) -> Result<native_host::IntegrationStatus, String> {
    if enabled {
        native_host::enable()
    } else {
        native_host::disable()
    }
}

// Static milestones help diagnose desktop startup without recording target data or paths.
#[cfg(debug_assertions)]
fn startup(step: &str) {
    eprintln!("[Qypher startup] {step}");
}
#[cfg(not(debug_assertions))]
fn startup(_: &str) {}

struct Active {
    id: String,
    cancel: ScanCancellation,
}
/// Atualização já baixada e verificada, instalada ao fechar o app ou quando o usuário pedir.
struct PendingUpdate {
    update: tauri_plugin_updater::Update,
    bytes: Vec<u8>,
}
struct AppState {
    db: PathBuf,
    active: Mutex<Option<Active>>,
    mutations: tokio::sync::Mutex<()>,
    source_target: Mutex<Option<(String, PathBuf)>>,
    exit_after_cancel: AtomicBool,
    update: Mutex<Option<PendingUpdate>>,
}

impl AppState {
    fn job_active(&self) -> bool {
        self.active
            .lock()
            .map(|active| active.is_some())
            .unwrap_or_else(|poisoned| poisoned.into_inner().is_some())
    }
}

/// Slot da execução em andamento. Libera o slot mesmo se o worker entrar em pânico
/// (senão novas análises seriam recusadas e o encerramento ficaria bloqueado para sempre)
/// e conclui o encerramento pedido enquanto a execução rodava.
pub(crate) struct ActiveSlot {
    app: tauri::AppHandle,
    released: bool,
}
impl ActiveSlot {
    pub(crate) fn new(app: tauri::AppHandle) -> Self {
        Self {
            app,
            released: false,
        }
    }
    /// Libera antes do evento final, para uma nova análise poder começar na tela de conclusão.
    pub(crate) fn release(&mut self) {
        let state = self.app.state::<AppState>();
        let mut active = state
            .active
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *active = None;
        self.released = true;
    }
}
impl Drop for ActiveSlot {
    fn drop(&mut self) {
        if !self.released {
            self.release();
        }
        if self
            .app
            .state::<AppState>()
            .exit_after_cancel
            .load(Ordering::Acquire)
        {
            self.app.exit(0);
        }
    }
}

#[tauri::command]
fn window_action(action: String, window: tauri::Window) -> Result<(), String> {
    match action.as_str() {
        "minimize" => window.minimize(),
        "maximize" => {
            if window.is_maximized().map_err(|e| e.to_string())? {
                window.unmaximize()
            } else {
                window.maximize()
            }
        }
        "close" => window.close(),
        _ => return Err("Ação de janela desconhecida.".into()),
    }
    .map_err(|e| e.to_string())
}

async fn with_store<T: Send + 'static>(
    path: PathBuf,
    f: impl FnOnce(Store) -> Result<T, String> + Send + 'static,
) -> Result<T, String> {
    tauri::async_runtime::spawn_blocking(move || f(Store::open(path)?))
        .await
        .map_err(|_| "Falha na tarefa de armazenamento.".to_string())?
}
#[tauri::command]
async fn snapshot(state: State<'_, AppState>) -> Result<Snapshot, String> {
    let result = with_store(state.db.clone(), |s| s.snapshot()).await;
    if result.is_ok() {
        startup("snapshot_ready");
    }
    result
}
#[tauri::command]
async fn create_project(
    name: String,
    url: String,
    state: State<'_, AppState>,
) -> Result<Project, String> {
    with_store(state.db.clone(), move |s| s.create_project(&name, &url)).await
}
#[tauri::command]
async fn start_scan(
    mut config: ScanConfig,
    app: tauri::AppHandle,
    state: State<'_, AppState>,
) -> Result<String, String> {
    let _guard = state.mutations.lock().await;
    let url = config.validate().map_err(|e| e.to_string())?;
    config.url = url.to_string();
    let project_id = config.project_id.clone();
    let project = with_store(state.db.clone(), move |s| s.project(&project_id)).await?;
    let project_url = parse_target(&project.url).map_err(|e| e.to_string())?;
    if project_url.origin() != url.origin() {
        return Err("A origem do alvo deve coincidir com a do projeto.".into());
    }
    // Mesma regra do Lab: o escopo da análise não pode ampliar o caminho cadastrado.
    let registered = project_url.path().trim_end_matches('/');
    let requested = config.path_prefix.trim_end_matches('/');
    if !registered.is_empty()
        && requested != registered
        && !requested.starts_with(&format!("{registered}/"))
    {
        return Err("O escopo não pode ampliar o caminho cadastrado no projeto. Analise só esse caminho ou cadastre a raiz do site como projeto.".into());
    }
    let scan = Scan::new(config);
    let id = scan.id.clone();
    let cancel = ScanCancellation::new();
    {
        let mut active = state
            .active
            .lock()
            .map_err(|_| "Falha no controle de execução.")?;
        if active.is_some() {
            return Err("Já existe uma auditoria em execução.".into());
        }
        *active = Some(Active {
            id: id.clone(),
            cancel: cancel.clone(),
        });
    }
    let initial = scan.clone();
    if let Err(e) = with_store(state.db.clone(), move |s| s.save_scan(&initial)).await {
        *state
            .active
            .lock()
            .map_err(|_| "Falha no controle de execução.")? = None;
        return Err(e);
    }
    let db = state.db.clone();
    tauri::async_runtime::spawn(async move {
        let mut slot = ActiveSlot::new(app.clone());
        let _ = app.emit("scan-progress", &scan);
        let fallback = scan.clone();
        let progress_app = app.clone();
        // Tarefa separada: um pânico no motor vira falha registrada, não um app travado.
        let worker = tauri::async_runtime::spawn(async move {
            scanner_http::run(scan, cancel, move |progress| {
                if progress.status == ScanStatus::Running {
                    let _ = progress_app.emit("scan-progress", progress);
                }
            })
            .await
        });
        let scan = worker.await.unwrap_or_else(|_| {
            let mut scan = fallback;
            scan.mark_crashed();
            scan
        });
        let save_scan = scan.clone();
        let saved = with_store(db, move |s| s.save_scan(&save_scan)).await;
        // Unlock before final event so a new scan can start from the completion view.
        slot.release();
        if let Err(error) = saved {
            let _ = app.emit(
                "storage-error",
                format!("Não foi possível salvar o resultado: {error}"),
            );
        }
        let _ = app.emit("scan-finished", &scan);
    });
    Ok(id)
}
#[tauri::command]
fn cancel_scan(id: String, state: State<'_, AppState>) -> Result<(), String> {
    let active = state
        .active
        .lock()
        .map_err(|_| "Falha no controle de execução.")?;
    if let Some(a) = active.as_ref().filter(|a| a.id == id) {
        a.cancel.cancel();
        Ok(())
    } else {
        Err("Nenhuma execução ativa com este ID.".into())
    }
}
#[tauri::command]
async fn purge_samples(id: String, state: State<'_, AppState>) -> Result<usize, String> {
    let _guard = state.mutations.lock().await;
    with_store(state.db.clone(), move |s| s.purge_samples(&id)).await
}
#[tauri::command]
async fn delete_scan(id: String, state: State<'_, AppState>) -> Result<(), String> {
    let _guard = state.mutations.lock().await;
    if state
        .active
        .lock()
        .map_err(|_| "Falha no controle de execução.")?
        .is_some()
    {
        return Err("Aguarde o encerramento da auditoria antes de excluir dados.".into());
    }
    with_store(state.db.clone(), move |s| s.delete_scan(&id)).await
}
#[tauri::command]
async fn delete_project(id: String, state: State<'_, AppState>) -> Result<(), String> {
    let _guard = state.mutations.lock().await;
    if state
        .active
        .lock()
        .map_err(|_| "Falha no controle de execução.")?
        .is_some()
    {
        return Err("Aguarde o encerramento da auditoria antes de excluir dados.".into());
    }
    with_store(state.db.clone(), move |s| s.delete_project(&id)).await
}
#[tauri::command]
async fn compare_scans(
    before: String,
    after: String,
    state: State<'_, AppState>,
) -> Result<Comparison, String> {
    with_store(state.db.clone(), move |s| {
        compare(&s.scan(&before)?, &s.scan(&after)?)
    })
    .await
}
#[tauri::command]
async fn export_scan(
    id: String,
    format: String,
    redact: bool,
    app: tauri::AppHandle,
    state: State<'_, AppState>,
) -> Result<Option<String>, String> {
    if !matches!(format.as_str(), "json" | "html" | "pdf") {
        return Err("Formato inválido.".into());
    }
    let report = with_store(state.db.clone(), move |s| {
        let scan = s.scan(&id)?;
        if scan.status == ScanStatus::Running {
            return Err("Finalize a auditoria antes de exportar.".into());
        }
        let p = s.project(&scan.config.project_id)?;
        Ok(scanner_report::build(&p, &scan, redact))
    })
    .await?;
    tauri::async_runtime::spawn_blocking(move || {
        let destination = app
            .dialog()
            .file()
            .add_filter("Qypher report", &[format.as_str()])
            .set_file_name(format!("qypher-{}.{}", &report.scan.id[..8], format))
            .blocking_save_file();
        let Some(destination) = destination else {
            return Ok(None);
        };
        let path = destination
            .into_path()
            .map_err(|_| "Destino não é um caminho local.".to_string())?;
        let bytes = match format.as_str() {
            "json" => scanner_report::json(&report)?,
            "html" => scanner_report::html(&report),
            _ => scanner_report::pdf(&report)?,
        };
        std::fs::write(&path, bytes)
            .map_err(|_| "Não foi possível escrever no destino selecionado.".to_string())?;
        Ok(Some(path.to_string_lossy().to_string()))
    })
    .await
    .map_err(|_| "Falha ao exportar relatório.".to_string())?
}

/// Versão já baixada e pronta para instalar (a interface pode montar depois do evento).
#[tauri::command]
fn update_status(state: State<'_, AppState>) -> Option<String> {
    state
        .update
        .lock()
        .ok()
        .and_then(|pending| pending.as_ref().map(|p| p.update.version.clone()))
}

/// Instala a atualização baixada e reinicia. Nunca interrompe uma análise em andamento.
#[tauri::command]
fn install_update(app: tauri::AppHandle, state: State<'_, AppState>) -> Result<(), String> {
    if state.job_active() {
        return Err("Aguarde a análise terminar para atualizar.".into());
    }
    let pending = state
        .update
        .lock()
        .map_err(|_| "Falha no controle de atualização.")?
        .take()
        .ok_or("Nenhuma atualização pronta para instalar.")?;
    // No Windows o instalador assume e o processo encerra aqui mesmo.
    if pending.update.install(&pending.bytes).is_err() {
        // Devolve a atualização baixada: o botão e o fechamento do app podem tentar de novo.
        if let Ok(mut slot) = state.update.lock() {
            *slot = Some(pending);
        }
        return Err("Não foi possível instalar a atualização. Tente novamente mais tarde.".into());
    }
    app.restart();
}

/// Verifica as releases assinadas e baixa em segundo plano. A instalação fica para o
/// fechamento do app (ou para o botão na barra de status), nunca no meio do trabalho.
#[cfg(not(debug_assertions))]
async fn prepare_update(app: tauri::AppHandle) {
    use tauri_plugin_updater::UpdaterExt;
    let Ok(updater) = app.updater() else {
        return;
    };
    // Sem rede ou sem release nova: silencioso, tenta de novo na próxima abertura.
    let Ok(Some(update)) = updater.check().await else {
        return;
    };
    let Ok(bytes) = update.download(|_, _| {}, || {}).await else {
        return;
    };
    let version = update.version.clone();
    if let Ok(mut pending) = app.state::<AppState>().update.lock() {
        *pending = Some(PendingUpdate { update, bytes });
    }
    let _ = app.emit("update-ready", version);
}

/// Instala a atualização pendente ao fechar, sem reabrir o app.
fn install_pending_update_on_exit(app: &tauri::AppHandle) {
    let state = app.state::<AppState>();
    if state.job_active() {
        return;
    }
    let pending = state.update.lock().ok().and_then(|mut p| p.take());
    if let Some(pending) = pending {
        let _ = pending
            .update
            .restart_after_install(false)
            .install(&pending.bytes);
    }
}

/// Prepara a pasta de dados e o banco local (migrations e execuções interrompidas).
fn open_store<R: tauri::Runtime>(app: &tauri::App<R>) -> Result<PathBuf, String> {
    #[cfg(debug_assertions)]
    let data = if let Some(directory) = std::env::var_os("QYPHER_PREVIEW_DATA_DIR") {
        let path = PathBuf::from(directory);
        if !path.is_absolute() {
            return Err("O perfil de prévia precisa de um caminho absoluto.".into());
        }
        path
    } else {
        app.path().app_data_dir().map_err(|e| e.to_string())?
    };
    #[cfg(not(debug_assertions))]
    let data = app.path().app_data_dir().map_err(|e| e.to_string())?;
    std::fs::create_dir_all(&data).map_err(|error| {
        format!(
            "Não foi possível criar a pasta de dados: {error}\n\nPasta: {}",
            data.display()
        )
    })?;
    let db = data.join("qypher.db");
    Store::open(&db)
        .and_then(|s| s.interrupt_abandoned())
        .map_err(|error| {
            format!(
                "Não foi possível abrir o banco local: {error}\n\nArquivo: {}",
                db.display()
            )
        })?;
    Ok(db)
}

/// Falha antes da janela existir: sem console em release, então avisa por diálogo nativo.
fn report_startup_failure(error: &str) {
    let detail = error
        .strip_prefix("error encountered during setup hook: ")
        .unwrap_or(error);
    rfd::MessageDialog::new()
        .set_level(rfd::MessageLevel::Error)
        .set_title("Qypher não conseguiu iniciar")
        .set_description(format!(
            "{detail}\n\nSe o problema continuar, feche outras instâncias do Qypher. Seus dados não foram apagados."
        ))
        .set_buttons(rfd::MessageButtons::Ok)
        .show();
}

pub fn run() {
    startup("runtime_build");
    if let Some(url) = native_host::scan_url_from_args(&std::env::args().collect::<Vec<_>>()) {
        if let Ok(mut pending) = PENDING_SCAN_URL.lock() {
            *pending = Some(url);
        }
    }
    let app = tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, args, _| {
            if let Some(url) = native_host::scan_url_from_args(&args) {
                if let Ok(mut pending) = PENDING_SCAN_URL.lock() {
                    *pending = Some(url.clone());
                }
                let _ = app.emit("scan-url", url);
            }
            if let Some(window) = app.get_webview_window("main") {
                let _ = window.show();
                let _ = window.set_focus();
            }
        }))
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_updater::Builder::new().build())
        .on_page_load(|_, payload| {
            if matches!(payload.event(), tauri::webview::PageLoadEvent::Finished) {
                startup("frontend_navigation_finished");
            }
        })
        .setup(|app| {
            startup("setup_entered");
            // Um erro devolvido aqui vira pânico dentro do Tauri, sem console em release:
            // avisa por diálogo nativo e encerra com código de erro.
            let db = match open_store(app) {
                Ok(db) => db,
                Err(error) => {
                    report_startup_failure(&error);
                    std::process::exit(1);
                }
            };
            app.manage(AppState {
                db,
                active: Mutex::new(None),
                mutations: tokio::sync::Mutex::new(()),
                source_target: Mutex::new(None),
                exit_after_cancel: AtomicBool::new(false),
                update: Mutex::new(None),
            });
            startup("store_ready");
            #[cfg(not(debug_assertions))]
            tauri::async_runtime::spawn(prepare_update(app.handle().clone()));
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            take_scan_url,
            browser_integration_status,
            set_browser_integration,
            snapshot,
            create_project,
            start_scan,
            cancel_scan,
            delete_scan,
            purge_samples,
            delete_project,
            compare_scans,
            export_scan,
            window_action,
            source_commands::pick_repository,
            source_commands::source_history,
            source_commands::start_source,
            source_commands::delete_source,
            source_commands::export_source,
            source_commands::antivirus_status,
            source_commands::source_reviews,
            source_commands::review_source,
            source_commands::source_predeploy,
            lab_commands::start_lab,
            lab_commands::lab_history,
            lab_commands::delete_lab,
            lab_commands::export_lab,
            update_status,
            install_update
        ])
        .on_window_event(|window, event| {
            // Fechar no meio de uma execução: esconde a janela, cancela e sai quando o worker
            // terminar (o slot encerra o app). Destruir a janela antes deixaria um processo
            // sem janela segurando a instância única.
            if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                let state = window.state::<AppState>();
                let active = state
                    .active
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                if let Some(a) = active.as_ref() {
                    api.prevent_close();
                    state.exit_after_cancel.store(true, Ordering::Release);
                    a.cancel.cancel();
                    let _ = window.hide();
                }
            }
        })
        .build(tauri::generate_context!());
    let app = match app {
        Ok(app) => app,
        Err(error) => {
            report_startup_failure(&error.to_string());
            std::process::exit(1);
        }
    };
    startup("runtime_built");
    app.run(|app, event| {
        if let tauri::RunEvent::Ready = event {
            startup("event_loop_ready");
        }
        if let tauri::RunEvent::ExitRequested { api, code, .. } = event {
            let state = app.state::<AppState>();
            let cancelling = {
                let active = state
                    .active
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                match active.as_ref() {
                    Some(a) => {
                        api.prevent_exit();
                        state.exit_after_cancel.store(true, Ordering::Release);
                        a.cancel.cancel();
                        true
                    }
                    None => false,
                }
            };
            if !cancelling && code != Some(tauri::RESTART_EXIT_CODE) {
                install_pending_update_on_exit(app);
            }
        }
    });
}
