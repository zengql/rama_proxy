#![cfg_attr(windows, windows_subsystem = "windows")]

mod tray;

use std::{
    collections::VecDeque,
    fs,
    io::Read,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::mpsc::{self, Receiver, SyncSender, TryRecvError},
    time::Duration,
};

#[cfg(windows)]
use std::os::windows::process::CommandExt as _;

use gpui_kit::component::{
    Disableable as _, IconName, Root, Selectable as _, StyledExt as _,
    button::{Button, ButtonVariants as _},
    checkbox::Checkbox,
    h_flex,
    input::{Input, InputState},
    scroll::ScrollableElement as _,
    v_flex,
};
use gpui_kit::{
    App, AppContext as _, Bounds, ClipboardItem, Context, Entity, InteractiveElement as _,
    IntoElement, ParentElement as _, Render, ScrollHandle, SharedString,
    StatefulInteractiveElement as _, Styled as _, Window, WindowBounds, WindowOptions, div,
    prelude::FluentBuilder as _, px, rgb, size,
};
use proxy_core::config::{
    ClientConfigFile, ClientTlsConfig, LocalAuthConfig, LocalHttpConnectConfig, LocalSocks5Config,
    LocalUdpConfig, LogConfig, TunnelClientConfig,
};
use serde::{Deserialize, Serialize};
use tray::TrayHandle;

const APP_NAME: &str = "Rama Proxy Client";
const ACCENT_DARK: u32 = 0x0d7046;
const CONSOLE_CHANNEL_CAPACITY: usize = 512;
const CONSOLE_MAX_BYTES: usize = 512 * 1024;
const CONSOLE_MAX_LINE_BYTES: usize = 8 * 1024;
const TRAY_MONITOR_INTERVAL: Duration = Duration::from_secs(60);
const TRAY_ERROR_PREFIX: &str = "Tray icon unavailable";
#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x08000000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
enum CloseAction {
    Ask,
    Exit,
    MinimizeToTray,
}

impl Default for CloseAction {
    fn default() -> Self {
        Self::Ask
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct GuiSettings {
    #[serde(default)]
    close_action: CloseAction,
    #[serde(default = "default_remember_config")]
    remember_config: bool,
    #[serde(default = "default_console_max_lines")]
    console_max_lines: usize,
    #[serde(default)]
    simplified_mode: bool,
    #[serde(default)]
    auto_start_client: bool,
}

impl Default for GuiSettings {
    fn default() -> Self {
        Self {
            close_action: CloseAction::Ask,
            remember_config: true,
            console_max_lines: default_console_max_lines(),
            simplified_mode: false,
            auto_start_client: false,
        }
    }
}

fn default_remember_config() -> bool {
    true
}

fn default_console_max_lines() -> usize {
    1000
}

#[derive(Debug, Clone)]
struct ClientForm {
    server_addr: String,
    shared_secret: String,
    client_id: String,
    pool_size: String,
    tunnel_idle_secs: u64,
    heartbeat_grace_secs: u64,
    connect_timeout_secs: String,
    heartbeat_interval_secs: String,
    heartbeat_timeout_secs: String,
    socks_bind: String,
    socks_port: String,
    socks_keepalive_secs: String,
    http_enabled: bool,
    http_bind: String,
    http_port: String,
    udp_enabled: bool,
    udp_idle_timeout_secs: String,
    auth_mode: String,
    auth_username: String,
    auth_password: String,
    tls_enabled: bool,
    tls_server_name: String,
    tls_ca_cert_path: String,
    tls_client_cert_path: String,
    tls_client_key_path: String,
    log_level: String,
    log_format: String,
}

impl Default for ClientForm {
    fn default() -> Self {
        Self::from_config(ClientConfigFile::default())
    }
}

impl ClientForm {
    fn from_config(config: ClientConfigFile) -> Self {
        let user = config.auth.users.first();
        Self {
            server_addr: config.client.server_addr,
            shared_secret: config.client.shared_secret,
            client_id: config.client.client_id,
            pool_size: config.client.pool_size.to_string(),
            tunnel_idle_secs: config.client.tunnel_idle_secs,
            heartbeat_grace_secs: config.client.heartbeat_grace_secs,
            connect_timeout_secs: config.client.connect_timeout_secs.to_string(),
            heartbeat_interval_secs: config.client.heartbeat_interval_secs.to_string(),
            heartbeat_timeout_secs: config.client.heartbeat_timeout_secs.to_string(),
            socks_bind: config.socks5.bind,
            socks_port: config.socks5.port.to_string(),
            socks_keepalive_secs: config.socks5.tcp_keepalive_secs.to_string(),
            http_enabled: config.http_connect.port.is_some(),
            http_bind: config.http_connect.bind,
            http_port: config.http_connect.port.unwrap_or(18080).to_string(),
            udp_enabled: config.udp.enabled,
            udp_idle_timeout_secs: config.udp.idle_timeout_secs.to_string(),
            auth_mode: config.auth.mode,
            auth_username: user.map(|user| user.username.clone()).unwrap_or_default(),
            auth_password: user.map(|user| user.password.clone()).unwrap_or_default(),
            tls_enabled: config.tls.enabled,
            tls_server_name: config.tls.server_name,
            tls_ca_cert_path: config.tls.ca_cert_path,
            tls_client_cert_path: config.tls.client_cert_path,
            tls_client_key_path: config.tls.client_key_path,
            log_level: config.log.level,
            log_format: config.log.format,
        }
    }

    fn to_config(&self) -> Result<ClientConfigFile, String> {
        let parse = |value: &str, name: &str| {
            value
                .trim()
                .parse::<u64>()
                .map_err(|_| format!("{name} must be a positive number"))
        };
        let parse_port = |value: &str, name: &str| {
            value
                .trim()
                .parse::<u16>()
                .map_err(|_| format!("{name} must be a valid port"))
        };
        let users = if self.auth_mode == "password" {
            vec![proxy_core::config::UserConfig {
                username: self.auth_username.clone(),
                password: self.auth_password.clone(),
            }]
        } else {
            Vec::new()
        };
        let config = ClientConfigFile {
            client: TunnelClientConfig {
                server_addr: self.server_addr.trim().to_string(),
                shared_secret: self.shared_secret.clone(),
                client_id: self.client_id.trim().to_string(),
                pool_size: parse(&self.pool_size, "pool size")? as usize,
                connect_timeout_secs: parse(&self.connect_timeout_secs, "connect timeout")?,
                heartbeat_interval_secs: parse(
                    &self.heartbeat_interval_secs,
                    "heartbeat interval",
                )?,
                heartbeat_timeout_secs: parse(&self.heartbeat_timeout_secs, "heartbeat timeout")?,
                tunnel_idle_secs: self.tunnel_idle_secs,
                heartbeat_grace_secs: self.heartbeat_grace_secs,
            },
            socks5: LocalSocks5Config {
                bind: self.socks_bind.trim().to_string(),
                port: parse_port(&self.socks_port, "SOCKS5 port")?,
                tcp_keepalive_secs: parse(&self.socks_keepalive_secs, "TCP keepalive")?,
            },
            http_connect: LocalHttpConnectConfig {
                bind: self.http_bind.trim().to_string(),
                port: self
                    .http_enabled
                    .then(|| parse_port(&self.http_port, "HTTP port"))
                    .transpose()?,
            },
            udp: LocalUdpConfig {
                enabled: self.udp_enabled,
                idle_timeout_secs: parse(&self.udp_idle_timeout_secs, "UDP idle timeout")?,
            },
            auth: LocalAuthConfig {
                mode: self.auth_mode.clone(),
                users,
            },
            tls: ClientTlsConfig {
                enabled: self.tls_enabled,
                server_name: self.tls_server_name.clone(),
                ca_cert_path: self.tls_ca_cert_path.clone(),
                insecure_skip_verify: false,
                client_cert_path: self.tls_client_cert_path.clone(),
                client_key_path: self.tls_client_key_path.clone(),
            },
            log: LogConfig {
                level: self.log_level.clone(),
                format: self.log_format.clone(),
            },
        };
        config.validate().map_err(|error| error.to_string())?;
        Ok(config)
    }
}

struct FormInputs {
    server_addr: Entity<InputState>,
    shared_secret: Entity<InputState>,
    client_id: Entity<InputState>,
    pool_size: Entity<InputState>,
    connect_timeout_secs: Entity<InputState>,
    heartbeat_interval_secs: Entity<InputState>,
    heartbeat_timeout_secs: Entity<InputState>,
    socks_bind: Entity<InputState>,
    socks_port: Entity<InputState>,
    socks_keepalive_secs: Entity<InputState>,
    http_bind: Entity<InputState>,
    http_port: Entity<InputState>,
    udp_idle_timeout_secs: Entity<InputState>,
    auth_username: Entity<InputState>,
    auth_password: Entity<InputState>,
    tls_server_name: Entity<InputState>,
    tls_ca_cert_path: Entity<InputState>,
    tls_client_cert_path: Entity<InputState>,
    tls_client_key_path: Entity<InputState>,
    log_level: Entity<InputState>,
    log_format: Entity<InputState>,
}

impl FormInputs {
    fn new(form: &ClientForm, window: &mut Window, cx: &mut Context<'_, ClientView>) -> Self {
        let mut input = |value: &str, masked: bool, cx: &mut Context<'_, ClientView>| {
            cx.new(|cx| {
                InputState::new(window, cx)
                    .default_value(value.to_string())
                    .masked(masked)
            })
        };
        Self {
            server_addr: input(&form.server_addr, false, cx),
            shared_secret: input(&form.shared_secret, true, cx),
            client_id: input(&form.client_id, false, cx),
            pool_size: input(&form.pool_size, false, cx),
            connect_timeout_secs: input(&form.connect_timeout_secs, false, cx),
            heartbeat_interval_secs: input(&form.heartbeat_interval_secs, false, cx),
            heartbeat_timeout_secs: input(&form.heartbeat_timeout_secs, false, cx),
            socks_bind: input(&form.socks_bind, false, cx),
            socks_port: input(&form.socks_port, false, cx),
            socks_keepalive_secs: input(&form.socks_keepalive_secs, false, cx),
            http_bind: input(&form.http_bind, false, cx),
            http_port: input(&form.http_port, false, cx),
            udp_idle_timeout_secs: input(&form.udp_idle_timeout_secs, false, cx),
            auth_username: input(&form.auth_username, false, cx),
            auth_password: input(&form.auth_password, true, cx),
            tls_server_name: input(&form.tls_server_name, false, cx),
            tls_ca_cert_path: input(&form.tls_ca_cert_path, false, cx),
            tls_client_cert_path: input(&form.tls_client_cert_path, false, cx),
            tls_client_key_path: input(&form.tls_client_key_path, false, cx),
            log_level: input(&form.log_level, false, cx),
            log_format: input(&form.log_format, false, cx),
        }
    }

    fn form(&self, state: &ClientView, cx: &App) -> ClientForm {
        let value = |input: &Entity<InputState>| input.read(cx).value().to_string();
        ClientForm {
            server_addr: value(&self.server_addr),
            shared_secret: value(&self.shared_secret),
            client_id: value(&self.client_id),
            pool_size: value(&self.pool_size),
            tunnel_idle_secs: state.app.read(cx).form.tunnel_idle_secs,
            heartbeat_grace_secs: state.app.read(cx).form.heartbeat_grace_secs,
            connect_timeout_secs: value(&self.connect_timeout_secs),
            heartbeat_interval_secs: value(&self.heartbeat_interval_secs),
            heartbeat_timeout_secs: value(&self.heartbeat_timeout_secs),
            socks_bind: value(&self.socks_bind),
            socks_port: value(&self.socks_port),
            socks_keepalive_secs: value(&self.socks_keepalive_secs),
            http_enabled: state.http_enabled,
            http_bind: value(&self.http_bind),
            http_port: value(&self.http_port),
            udp_enabled: state.udp_enabled,
            udp_idle_timeout_secs: value(&self.udp_idle_timeout_secs),
            auth_mode: state.auth_mode.clone(),
            auth_username: value(&self.auth_username),
            auth_password: value(&self.auth_password),
            tls_enabled: state.tls_enabled,
            tls_server_name: value(&self.tls_server_name),
            tls_ca_cert_path: value(&self.tls_ca_cert_path),
            tls_client_cert_path: value(&self.tls_client_cert_path),
            tls_client_key_path: value(&self.tls_client_key_path),
            log_level: value(&self.log_level),
            log_format: value(&self.log_format),
        }
    }
}

pub(crate) enum TrayCommand {
    Show,
    ToggleClient,
    Quit,
}

struct AppState {
    config_path: PathBuf,
    settings_path: PathBuf,
    settings: GuiSettings,
    form: ClientForm,
    console_sender: SyncSender<String>,
    console_lines: VecDeque<String>,
    console_bytes: usize,
    process: Option<Child>,
    status: String,
    error: Option<String>,
    exiting: bool,
    tray: Option<TrayHandle>,
    window_handle: Option<gpui_kit::AnyWindowHandle>,
    active_view: Option<Entity<ClientView>>,
}

impl AppState {
    fn new(tray: Option<TrayHandle>, console_sender: SyncSender<String>) -> Self {
        let config_path = default_client_config_path();
        let settings_path = app_data_dir().join("gui.toml");
        let mut settings: GuiSettings = read_toml(&settings_path).unwrap_or_default();
        if !matches!(settings.console_max_lines, 500 | 1000 | 5000) {
            settings.console_max_lines = default_console_max_lines();
        }
        let persisted = read_toml::<ClientConfigFile>(&config_path)
            .map(ClientForm::from_config)
            .unwrap_or_default();
        let form = if settings.remember_config {
            persisted
        } else {
            ClientForm::default()
        };
        let mut state = Self {
            config_path,
            settings_path,
            settings,
            form,
            console_sender,
            console_lines: VecDeque::new(),
            console_bytes: 0,
            process: None,
            status: "Ready".to_string(),
            error: None,
            exiting: false,
            tray,
            window_handle: None,
            active_view: None,
        };
        state.persist_settings();
        state.sync_tray_state();
        state
    }

    fn tray_available(&self) -> bool {
        self.tray.as_ref().is_some_and(TrayHandle::is_available)
    }

    fn sync_tray_state(&self) {
        if let Some(tray) = &self.tray {
            tray.set_client_running(self.process.is_some());
        }
    }

    fn save_form(&mut self, form: ClientForm) -> bool {
        let result = form
            .to_config()
            .and_then(|config| toml::to_string_pretty(&config).map_err(|error| error.to_string()))
            .and_then(|content| write_file(&self.config_path, content));
        match result {
            Ok(()) => {
                self.form = form;
                self.error = None;
                self.status = format!("Saved {}", self.config_path.display());
                true
            }
            Err(error) => {
                self.error = Some(error);
                false
            }
        }
    }

    fn start_client_with_form(&mut self, form: ClientForm) -> bool {
        if !self.save_form(form) {
            return false;
        }
        if self.process.is_some() {
            self.status = "Client is already running".to_string();
            return true;
        }
        let mut command = Command::new(proxy_executable());
        command
            .args(["client", "--config"])
            .arg(&self.config_path)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        #[cfg(windows)]
        command.creation_flags(CREATE_NO_WINDOW);
        match command.spawn() {
            Ok(mut child) => {
                self.status = format!("Client running (pid {})", child.id());
                self.append_console(format!("[gui] {}", self.status));
                if let Some(stdout) = child.stdout.take() {
                    spawn_console_reader(stdout, "", self.console_sender.clone());
                }
                if let Some(stderr) = child.stderr.take() {
                    spawn_console_reader(stderr, "[stderr] ", self.console_sender.clone());
                }
                self.process = Some(child);
                self.error = None;
                self.sync_tray_state();
                true
            }
            Err(error) => {
                let message = format!("Unable to start proxy-core: {error}");
                self.append_console(format!("[gui] {message}"));
                self.error = Some(message);
                false
            }
        }
    }

    fn start_client_from_saved(&mut self) -> bool {
        let form = self.form.clone();
        self.start_client_with_form(form)
    }

    fn stop_client(&mut self) {
        if let Some(mut child) = self.process.take() {
            let _ = child.kill();
            let _ = child.wait();
            self.status = "Client stopped".to_string();
            self.append_console("[gui] Client stopped".to_string());
            self.sync_tray_state();
        }
    }

    fn refresh_process_state(&mut self) -> bool {
        let exited = self
            .process
            .as_mut()
            .and_then(|child| child.try_wait().ok().flatten());
        if let Some(status) = exited {
            self.process = None;
            self.status = format!("Client exited ({status})");
            self.append_console(format!("[gui] {}", self.status));
            self.sync_tray_state();
            return true;
        }
        false
    }

    fn append_console(&mut self, line: String) {
        push_console_line(
            &mut self.console_lines,
            &mut self.console_bytes,
            self.settings.console_max_lines,
            line,
        );
    }

    fn trim_console(&mut self) {
        while self.console_lines.len() > self.settings.console_max_lines
            || self.console_bytes > CONSOLE_MAX_BYTES
        {
            let Some(removed) = self.console_lines.pop_front() else {
                break;
            };
            self.console_bytes = self.console_bytes.saturating_sub(removed.len());
        }
    }

    fn clear_console(&mut self) {
        self.console_lines.clear();
        self.console_bytes = 0;
    }

    fn persist_settings(&mut self) {
        let result = toml::to_string_pretty(&self.settings)
            .map_err(|error| error.to_string())
            .and_then(|content| write_file(&self.settings_path, content));
        if let Err(error) = result {
            self.error = Some(format!("Unable to save GUI settings: {error}"));
        }
    }
}

impl Drop for AppState {
    fn drop(&mut self) {
        self.stop_client();
    }
}

struct ClientView {
    app: Entity<AppState>,
    inputs: FormInputs,
    console_scroll_handle: ScrollHandle,
    follow_console: bool,
    http_enabled: bool,
    udp_enabled: bool,
    tls_enabled: bool,
    auth_mode: String,
    remember_close_action: bool,
    show_close_confirmation: bool,
    show_settings: bool,
}

impl ClientView {
    fn new(
        app: Entity<AppState>,
        show_settings: bool,
        window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) -> Self {
        let form = app.read(cx).form.clone();
        Self {
            app,
            inputs: FormInputs::new(&form, window, cx),
            console_scroll_handle: ScrollHandle::new(),
            follow_console: false,
            http_enabled: form.http_enabled,
            udp_enabled: form.udp_enabled,
            tls_enabled: form.tls_enabled,
            auth_mode: form.auth_mode,
            remember_close_action: false,
            show_close_confirmation: false,
            show_settings,
        }
    }

    fn save_config(&mut self, cx: &mut Context<'_, Self>) -> bool {
        let form = self.inputs.form(self, cx);
        self.app.update(cx, |app, _| app.save_form(form))
    }

    fn start_client(&mut self, cx: &mut Context<'_, Self>) {
        let form = self.inputs.form(self, cx);
        let started = self
            .app
            .update(cx, |app, _| app.start_client_with_form(form));
        if !started {
            self.show_settings = true;
        } else if self.follow_console {
            self.console_scroll_handle.scroll_to_bottom();
        }
    }

    fn stop_client(&mut self, cx: &mut Context<'_, Self>) {
        self.app.update(cx, |app, _| app.stop_client());
        if self.follow_console {
            self.console_scroll_handle.scroll_to_bottom();
        }
    }

    fn input_row(
        label: &'static str,
        required: bool,
        input: &Entity<InputState>,
    ) -> impl IntoElement {
        h_flex()
            .w_full()
            .gap_3()
            .items_center()
            .child(div().w(px(164.)).flex_none().text_sm().child(if required {
                format!("{label} *")
            } else {
                label.to_string()
            }))
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .child(Input::new(input).min_w_0().w_full()),
            )
    }

    fn section(title: &'static str, content: impl IntoElement) -> impl IntoElement {
        v_flex()
            .w_full()
            .gap_3()
            .pb_5()
            .border_b_1()
            .border_color(rgb(0xdfe5e2))
            .child(
                div()
                    .text_lg()
                    .font_semibold()
                    .text_color(rgb(ACCENT_DARK))
                    .child(title),
            )
            .child(content)
    }

    fn stacked_input(label: &'static str, input: &Entity<InputState>) -> impl IntoElement {
        v_flex()
            .w_full()
            .gap_2()
            .child(div().text_sm().child(label))
            .child(Input::new(input).min_w_0().w_full())
    }

    fn ladder_mark() -> impl IntoElement {
        let rail = || {
            div()
                .absolute()
                .top(px(7.))
                .h(px(28.))
                .w(px(5.))
                .rounded(px(2.5))
                .bg(rgb(0x47d17a))
        };
        let rung = |top| {
            div()
                .absolute()
                .left(px(11.))
                .top(px(top))
                .h(px(4.))
                .w(px(20.))
                .rounded(px(2.))
                .bg(rgb(0x47d17a))
        };
        div()
            .relative()
            .size(px(42.))
            .flex_none()
            .rounded(px(7.))
            .bg(rgb(0x0f2d24))
            .child(rail().left(px(10.)))
            .child(rail().right(px(10.)))
            .child(rung(12.))
            .child(rung(20.))
            .child(rung(28.))
    }

    fn render_tunnel(&self) -> impl IntoElement {
        Self::section(
            "Tunnel",
            v_flex()
                .gap_3()
                .child(Self::input_row(
                    "Server address",
                    true,
                    &self.inputs.server_addr,
                ))
                .child(Self::input_row(
                    "Shared secret",
                    true,
                    &self.inputs.shared_secret,
                ))
                .child(Self::input_row("Client ID", true, &self.inputs.client_id))
                .child(Self::input_row("Pool size", false, &self.inputs.pool_size))
                .child(Self::input_row(
                    "Connect timeout (s)",
                    false,
                    &self.inputs.connect_timeout_secs,
                ))
                .child(Self::input_row(
                    "Heartbeat interval (s)",
                    false,
                    &self.inputs.heartbeat_interval_secs,
                ))
                .child(Self::input_row(
                    "Heartbeat timeout (s)",
                    false,
                    &self.inputs.heartbeat_timeout_secs,
                )),
        )
    }

    fn render_listeners(&self, cx: &Context<'_, Self>) -> impl IntoElement {
        let http_view = cx.entity();
        let udp_view = http_view.clone();
        Self::section(
            "Local listeners",
            v_flex()
                .gap_3()
                .child(Self::input_row("SOCKS5 IP", true, &self.inputs.socks_bind))
                .child(Self::input_row(
                    "SOCKS5 port",
                    true,
                    &self.inputs.socks_port,
                ))
                .child(Self::input_row(
                    "TCP keepalive (s)",
                    false,
                    &self.inputs.socks_keepalive_secs,
                ))
                .child(
                    Checkbox::new("http-enabled")
                        .label("Enable HTTP CONNECT")
                        .checked(self.http_enabled)
                        .on_click(move |checked, _, cx| {
                            http_view.update(cx, |state, cx| {
                                state.http_enabled = *checked;
                                cx.notify();
                            });
                        }),
                )
                .when(self.http_enabled, |content| {
                    content
                        .child(Self::input_row("HTTP IP", true, &self.inputs.http_bind))
                        .child(Self::input_row("HTTP port", true, &self.inputs.http_port))
                })
                .child(
                    Checkbox::new("udp-enabled")
                        .label("Enable UDP relay")
                        .checked(self.udp_enabled)
                        .on_click(move |checked, _, cx| {
                            udp_view.update(cx, |state, cx| {
                                state.udp_enabled = *checked;
                                cx.notify();
                            });
                        }),
                )
                .child(Self::input_row(
                    "UDP idle timeout (s)",
                    false,
                    &self.inputs.udp_idle_timeout_secs,
                )),
        )
    }

    fn render_authentication(&self, cx: &Context<'_, Self>) -> impl IntoElement {
        let none_view = cx.entity();
        let password_view = none_view.clone();
        Self::section(
            "Authentication",
            v_flex()
                .gap_3()
                .child(
                    h_flex()
                        .gap_2()
                        .child(
                            Button::new("auth-none")
                                .label("None")
                                .selected(self.auth_mode == "none")
                                .on_click(move |_, _, cx| {
                                    none_view.update(cx, |state, cx| {
                                        state.auth_mode = "none".to_string();
                                        cx.notify();
                                    });
                                }),
                        )
                        .child(
                            Button::new("auth-password")
                                .label("Username / password")
                                .selected(self.auth_mode == "password")
                                .on_click(move |_, _, cx| {
                                    password_view.update(cx, |state, cx| {
                                        state.auth_mode = "password".to_string();
                                        cx.notify();
                                    });
                                }),
                        ),
                )
                .when(self.auth_mode == "password", |content| {
                    content
                        .child(Self::stacked_input("Username", &self.inputs.auth_username))
                        .child(Self::stacked_input("Password", &self.inputs.auth_password))
                }),
        )
    }

    fn render_tls(&self, cx: &Context<'_, Self>) -> impl IntoElement {
        let view = cx.entity();
        Self::section(
            "TLS",
            v_flex()
                .gap_3()
                .child(
                    Checkbox::new("tls-enabled")
                        .label("Enable TLS")
                        .checked(self.tls_enabled)
                        .on_click(move |checked, _, cx| {
                            view.update(cx, |state, cx| {
                                state.tls_enabled = *checked;
                                cx.notify();
                            });
                        }),
                )
                .when(self.tls_enabled, |content| {
                    content
                        .child(Self::stacked_input(
                            "Server name",
                            &self.inputs.tls_server_name,
                        ))
                        .child(Self::stacked_input(
                            "CA certificate",
                            &self.inputs.tls_ca_cert_path,
                        ))
                        .child(Self::stacked_input(
                            "Client certificate",
                            &self.inputs.tls_client_cert_path,
                        ))
                        .child(Self::stacked_input(
                            "Client key",
                            &self.inputs.tls_client_key_path,
                        ))
                }),
        )
    }

    fn render_logging(&self) -> impl IntoElement {
        Self::section(
            "Logging",
            v_flex()
                .gap_3()
                .child(Self::stacked_input("Level", &self.inputs.log_level))
                .child(Self::stacked_input("Format", &self.inputs.log_format)),
        )
    }

    fn render_main(&self, cx: &Context<'_, Self>) -> impl IntoElement {
        let settings_view = cx.entity();
        let run_view = settings_view.clone();
        let clear_view = settings_view.clone();
        let follow_view = settings_view.clone();
        let manual_scroll_view = settings_view.clone();
        let copy_view = settings_view.clone();
        let header = h_flex()
            .w_full()
            .justify_between()
            .items_center()
            .gap_4()
            .pb_4()
            .border_b_1()
            .border_color(rgb(0xdfe5e2))
            .child(
                h_flex()
                    .flex_1()
                    .min_w_0()
                    .gap_3()
                    .items_center()
                    .child(Self::ladder_mark())
                    .child(div().text_xl().font_semibold().child(APP_NAME)),
            )
            .child(
                Button::new("open-settings")
                    .ml_auto()
                    .flex_none()
                    .icon(IconName::Settings)
                    .label("Settings")
                    .tooltip("Settings")
                    .on_click(move |_, _, cx| {
                        settings_view.update(cx, |state, cx| {
                            state.show_settings = true;
                            cx.notify();
                        });
                    }),
            );
        let app = self.app.read(cx);
        let running = app.process.is_some();
        let console_len = app.console_lines.len();
        let console_max_lines = app.settings.console_max_lines;
        let console_empty = app.console_lines.is_empty();
        let console_lines = app
            .console_lines
            .iter()
            .map(|line| div().child(SharedString::from(line.clone())))
            .collect::<Vec<_>>();
        let error = app.error.clone();
        let controls = h_flex()
            .w_full()
            .justify_between()
            .items_center()
            .gap_4()
            .child(
                v_flex()
                    .flex_1()
                    .min_w_0()
                    .gap_1()
                    .child(div().text_lg().font_semibold().child("Client service"))
                    .child(div().text_sm().text_color(rgb(0x63706a)).child(if running {
                        "Traffic forwarding is enabled"
                    } else {
                        "Traffic forwarding is disabled"
                    })),
            )
            .child(if running {
                Button::new("disable-client")
                    .flex_none()
                    .danger()
                    .icon(IconName::Pause)
                    .label("Disable")
                    .on_click(move |_, _, cx| {
                        run_view.update(cx, |state, cx| {
                            state.stop_client(cx);
                            cx.notify();
                        });
                    })
            } else {
                Button::new("enable-client")
                    .flex_none()
                    .primary()
                    .icon(IconName::Play)
                    .label("Enable")
                    .on_click(move |_, _, cx| {
                        run_view.update(cx, |state, cx| {
                            state.start_client(cx);
                            cx.notify();
                        });
                    })
            });
        let console = v_flex()
            .flex_1()
            .min_h_0()
            .gap_3()
            .child(
                h_flex()
                    .w_full()
                    .justify_between()
                    .items_center()
                    .gap_3()
                    .flex_wrap()
                    .child(
                        h_flex()
                            .flex_1()
                            .min_w(px(112.))
                            .items_center()
                            .gap_2()
                            .child(div().text_lg().font_semibold().child("Console"))
                            .child(
                                div()
                                    .text_sm()
                                    .text_color(rgb(0x63706a))
                                    .child(format!("{console_len} / {console_max_lines} lines",)),
                            ),
                    )
                    .child(
                        Button::new("follow-console")
                            .flex_none()
                            .icon(IconName::ChevronDown)
                            .label("Follow latest")
                            .tooltip("Toggle automatic scrolling to the newest console output")
                            .selected(self.follow_console)
                            .on_click(move |_, _, cx| {
                                follow_view.update(cx, |state, cx| {
                                    state.follow_console = !state.follow_console;
                                    if state.follow_console {
                                        state.console_scroll_handle.scroll_to_bottom();
                                    }
                                    cx.notify();
                                });
                            }),
                    )
                    .child(
                        Button::new("copy-console")
                            .flex_none()
                            .label("Copy logs")
                            .tooltip("Copy all retained log lines")
                            .disabled(console_empty)
                            .on_click(move |_, _, cx| {
                                let text = copy_view
                                    .read(cx)
                                    .app
                                    .read(cx)
                                    .console_lines
                                    .iter()
                                    .map(String::as_str)
                                    .collect::<Vec<_>>()
                                    .join("\n");
                                cx.write_to_clipboard(ClipboardItem::new_string(text));
                            }),
                    )
                    .child(
                        Button::new("clear-console")
                            .flex_none()
                            .icon(IconName::Delete)
                            .label("Clear")
                            .tooltip("Clear console")
                            .on_click(move |_, _, cx| {
                                clear_view.update(cx, |state, cx| {
                                    state.app.update(cx, |app, _| app.clear_console());
                                    state.console_scroll_handle = ScrollHandle::new();
                                    cx.notify();
                                });
                            }),
                    ),
            )
            .child(
                div()
                    .relative()
                    .flex_1()
                    .min_h_0()
                    .rounded(px(6.))
                    .border_1()
                    .border_color(rgb(0x243a32))
                    .bg(rgb(0x10221c))
                    .overflow_hidden()
                    .child(
                        div()
                            .id("console-scroll")
                            .absolute()
                            .inset_0()
                            .flex()
                            .flex_col()
                            .track_scroll(&self.console_scroll_handle)
                            .overflow_y_scroll()
                            .vertical_scrollbar(&self.console_scroll_handle)
                            .font_family("Consolas")
                            .text_sm()
                            .text_color(rgb(0xc8ded4))
                            .on_scroll_wheel(move |_, _, cx| {
                                manual_scroll_view.update(cx, |state, cx| {
                                    if state.follow_console {
                                        state.follow_console = false;
                                        cx.notify();
                                    }
                                });
                            })
                            .child(
                                v_flex()
                                    .flex_none()
                                    .w_full()
                                    .px_4()
                                    .py_3()
                                    .when(console_empty, |view| view.child("No console output."))
                                    .children(console_lines),
                            ),
                    ),
            );
        v_flex()
            .absolute()
            .top(px(24.))
            .right(px(24.))
            .bottom(px(24.))
            .left(px(24.))
            .gap_5()
            .child(header)
            .child(controls)
            .when_some(error, |content, error| {
                content.child(
                    div()
                        .w_full()
                        .px_3()
                        .py_2()
                        .rounded(px(5.))
                        .bg(rgb(0xffe7e5))
                        .text_color(rgb(0xa4231d))
                        .text_sm()
                        .child(error),
                )
            })
            .child(console)
    }

    fn render_close_confirmation(&self, cx: &Context<'_, Self>) -> impl IntoElement {
        let view = cx.entity();
        let cancel_view = view.clone();
        let minimize_view = view.clone();
        let exit_view = view.clone();
        div()
            .absolute()
            .top(px(0.))
            .right(px(0.))
            .bottom(px(0.))
            .left(px(0.))
            .bg(rgb(0x000000))
            .child(
                v_flex()
                    .absolute()
                    .top(px(220.))
                    .left(px(320.))
                    .right(px(320.))
                    .gap_4()
                    .p_6()
                    .rounded(px(8.))
                    .bg(rgb(0xf7faf8))
                    .border_1()
                    .border_color(rgb(0xdfe5e2))
                    .child(div().text_lg().font_semibold().child("Close Rama Proxy"))
                    .child("What should happen when the window closes?")
                    .child(
                        Checkbox::new("remember-close-action")
                            .label("Remember this choice")
                            .checked(self.remember_close_action)
                            .on_click(move |checked, _, cx| {
                                view.update(cx, |state, cx| {
                                    state.remember_close_action = *checked;
                                    cx.notify();
                                });
                            }),
                    )
                    .child(
                        h_flex()
                            .justify_end()
                            .gap_2()
                            .child(
                                Button::new("close-cancel")
                                    .icon(IconName::Close)
                                    .label("Cancel")
                                    .on_click(move |_, _, cx| {
                                        cancel_view.update(cx, |state, cx| {
                                            state.show_close_confirmation = false;
                                            cx.notify();
                                        });
                                    }),
                            )
                            .child(
                                Button::new("close-minimize")
                                    .icon(IconName::WindowMinimize)
                                    .label("Close to tray")
                                    .on_click(move |_, window, cx| {
                                        apply_close_choice(
                                            &minimize_view,
                                            CloseAction::MinimizeToTray,
                                            window,
                                            cx,
                                        );
                                    }),
                            )
                            .child(
                                Button::new("close-exit")
                                    .danger()
                                    .icon(IconName::WindowClose)
                                    .label("Exit")
                                    .on_click(move |_, window, cx| {
                                        apply_close_choice(
                                            &exit_view,
                                            CloseAction::Exit,
                                            window,
                                            cx,
                                        );
                                    }),
                            ),
                    ),
            )
    }

    fn render_settings(&self, wide: bool, cx: &Context<'_, Self>) -> impl IntoElement {
        let back_view = cx.entity();
        let save_view = back_view.clone();
        let remember_view = back_view.clone();
        let simplified_view = back_view.clone();
        let auto_start_view = back_view.clone();
        let ask_view = back_view.clone();
        let exit_view = back_view.clone();
        let tray_view = back_view.clone();
        let lines_500_view = back_view.clone();
        let lines_1000_view = back_view.clone();
        let lines_5000_view = back_view.clone();
        let app = self.app.read(cx);
        let config_display = format!("Config: {}", app.config_path.display());
        let settings = app.settings.clone();
        let error = app.error.clone();
        let header = h_flex()
            .w_full()
            .justify_between()
            .items_center()
            .gap_4()
            .pb_4()
            .border_b_1()
            .border_color(rgb(0xdfe5e2))
            .child(
                h_flex()
                    .flex_1()
                    .min_w_0()
                    .gap_3()
                    .items_center()
                    .child(
                        Button::new("back-to-client")
                            .icon(IconName::ArrowLeft)
                            .label("Back")
                            .tooltip("Back")
                            .on_click(move |_, _, cx| {
                                back_view.update(cx, |state, cx| {
                                    state.show_settings = false;
                                    cx.notify();
                                });
                            }),
                    )
                    .child(
                        v_flex()
                            .gap_1()
                            .child(div().text_xl().font_semibold().child("Settings"))
                            .child(
                                div()
                                    .text_sm()
                                    .text_color(rgb(0x63706a))
                                    .child(config_display),
                            ),
                    ),
            )
            .child(
                Button::new("save-settings")
                    .ml_auto()
                    .flex_none()
                    .primary()
                    .icon(IconName::HardDrive)
                    .label("Save")
                    .on_click(move |_, _, cx| {
                        save_view.update(cx, |state, cx| {
                            if state.save_config(cx) {
                                let has_error = state.app.update(cx, |app, _| {
                                    app.persist_settings();
                                    app.error.is_some()
                                });
                                if !has_error {
                                    state.show_settings = false;
                                }
                            }
                            cx.notify();
                        });
                    }),
            );
        let left = v_flex()
            .flex_1()
            .flex_basis(px(0.))
            .min_w_0()
            .gap_5()
            .child(self.render_tunnel())
            .child(self.render_listeners(cx));
        let right = v_flex()
            .flex_1()
            .flex_basis(px(0.))
            .min_w_0()
            .gap_5()
            .child(self.render_authentication(cx))
            .child(self.render_tls(cx))
            .child(self.render_logging())
            .child(Self::section(
                "Application",
                v_flex()
                    .gap_4()
                    .child(
                        Checkbox::new("remember-configuration")
                            .label("Remember configuration locally")
                            .checked(settings.remember_config)
                            .on_click(move |checked, _, cx| {
                                remember_view.update(cx, |state, cx| {
                                    state.app.update(cx, |app, _| {
                                        app.settings.remember_config = *checked;
                                        app.persist_settings();
                                    });
                                    cx.notify();
                                });
                            }),
                    )
                    .child(
                        Checkbox::new("simplified-mode")
                            .label("Simplified mode (start windowless in tray)")
                            .checked(settings.simplified_mode)
                            .on_click(move |checked, _, cx| {
                                simplified_view.update(cx, |state, cx| {
                                    state.app.update(cx, |app, _| {
                                        app.settings.simplified_mode = *checked;
                                        app.persist_settings();
                                    });
                                    cx.notify();
                                });
                            }),
                    )
                    .child(
                        Checkbox::new("auto-start-client")
                            .label("Auto-start client on launch")
                            .checked(settings.auto_start_client)
                            .on_click(move |checked, _, cx| {
                                auto_start_view.update(cx, |state, cx| {
                                    state.app.update(cx, |app, _| {
                                        app.settings.auto_start_client = *checked;
                                        app.persist_settings();
                                    });
                                    cx.notify();
                                });
                            }),
                    )
                    .child(
                        v_flex()
                            .gap_2()
                            .child(div().text_sm().child("Close button behavior"))
                            .child(
                                h_flex()
                                    .gap_2()
                                    .child(
                                        Button::new("close-behavior-ask")
                                            .label("Ask")
                                            .selected(settings.close_action == CloseAction::Ask)
                                            .on_click(move |_, _, cx| {
                                                ask_view.update(cx, |state, cx| {
                                                    state.app.update(cx, |app, _| {
                                                        app.settings.close_action =
                                                            CloseAction::Ask;
                                                        app.persist_settings();
                                                    });
                                                    cx.notify();
                                                });
                                            }),
                                    )
                                    .child(
                                        Button::new("close-behavior-exit")
                                            .label("Exit")
                                            .selected(settings.close_action == CloseAction::Exit)
                                            .on_click(move |_, _, cx| {
                                                exit_view.update(cx, |state, cx| {
                                                    state.app.update(cx, |app, _| {
                                                        app.settings.close_action =
                                                            CloseAction::Exit;
                                                        app.persist_settings();
                                                    });
                                                    cx.notify();
                                                });
                                            }),
                                    )
                                    .child(
                                        Button::new("close-behavior-tray")
                                            .label("Close to tray")
                                            .selected(
                                                settings.close_action
                                                    == CloseAction::MinimizeToTray,
                                            )
                                            .on_click(move |_, _, cx| {
                                                tray_view.update(cx, |state, cx| {
                                                    state.app.update(cx, |app, _| {
                                                        app.settings.close_action =
                                                            CloseAction::MinimizeToTray;
                                                        app.persist_settings();
                                                    });
                                                    cx.notify();
                                                });
                                            }),
                                    ),
                            ),
                    )
                    .child(
                        v_flex()
                            .gap_2()
                            .child(div().text_sm().child("Console cache"))
                            .child(
                                h_flex()
                                    .gap_2()
                                    .child(
                                        Button::new("console-lines-500")
                                            .label("500 lines")
                                            .selected(settings.console_max_lines == 500)
                                            .on_click(move |_, _, cx| {
                                                lines_500_view.update(cx, |state, cx| {
                                                    state.app.update(cx, |app, _| {
                                                        app.settings.console_max_lines = 500;
                                                        app.trim_console();
                                                        app.persist_settings();
                                                    });
                                                    cx.notify();
                                                });
                                            }),
                                    )
                                    .child(
                                        Button::new("console-lines-1000")
                                            .label("1,000 lines")
                                            .selected(settings.console_max_lines == 1000)
                                            .on_click(move |_, _, cx| {
                                                lines_1000_view.update(cx, |state, cx| {
                                                    state.app.update(cx, |app, _| {
                                                        app.settings.console_max_lines = 1000;
                                                        app.trim_console();
                                                        app.persist_settings();
                                                    });
                                                    cx.notify();
                                                });
                                            }),
                                    )
                                    .child(
                                        Button::new("console-lines-5000")
                                            .label("5,000 lines")
                                            .selected(settings.console_max_lines == 5000)
                                            .on_click(move |_, _, cx| {
                                                lines_5000_view.update(cx, |state, cx| {
                                                    state.app.update(cx, |app, _| {
                                                        app.settings.console_max_lines = 5000;
                                                        app.trim_console();
                                                        app.persist_settings();
                                                    });
                                                    cx.notify();
                                                });
                                            }),
                                    ),
                            ),
                    ),
            ));
        let columns = if wide {
            h_flex()
                .w_full()
                .items_start()
                .gap_6()
                .child(left)
                .child(right)
        } else {
            h_flex()
                .w_full()
                .items_start()
                .child(v_flex().w_full().gap_5().child(left).child(right))
        };
        v_flex()
            .absolute()
            .top(px(24.))
            .right(px(24.))
            .bottom(px(24.))
            .left(px(24.))
            .gap_4()
            .child(header)
            .child(
                div()
                    .id("settings-scroll")
                    .flex_1()
                    .min_h_0()
                    .overflow_y_scroll()
                    .overflow_scrollbar()
                    .pr_3()
                    .child(columns),
            )
            .when_some(error, |content, error| {
                content.child(
                    div()
                        .w_full()
                        .px_3()
                        .py_2()
                        .rounded(px(5.))
                        .bg(rgb(0xffe7e5))
                        .text_color(rgb(0xa4231d))
                        .text_sm()
                        .child(error),
                )
            })
    }
}

impl Render for ClientView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        self.app.update(cx, |app, _| app.refresh_process_state());
        let viewport = window.viewport_size();
        let wide = viewport.width >= px(1040.);
        div()
            .w(viewport.width)
            .h(viewport.height)
            .relative()
            .bg(rgb(0xf7faf8))
            .text_color(rgb(0x1c2722))
            .when(self.show_settings, |content| {
                content.child(self.render_settings(wide, cx))
            })
            .when(!self.show_settings, |content| {
                content.child(self.render_main(cx))
            })
            .when(self.show_close_confirmation, |content| {
                content.child(self.render_close_confirmation(cx))
            })
    }
}

fn spawn_console_reader<R>(mut reader: R, prefix: &'static str, sender: SyncSender<String>)
where
    R: Read + Send + 'static,
{
    std::thread::spawn(move || {
        let mut buffer = [0_u8; 4096];
        let mut line = Vec::with_capacity(CONSOLE_MAX_LINE_BYTES);
        let mut truncated = false;
        let send_line = |line: &[u8], truncated: bool| {
            let suffix = if truncated { " ... [truncated]" } else { "" };
            let _ = sender.try_send(format!("{prefix}{}{suffix}", String::from_utf8_lossy(line)));
        };
        loop {
            let Ok(read) = reader.read(&mut buffer) else {
                break;
            };
            if read == 0 {
                break;
            }
            for byte in &buffer[..read] {
                if *byte == b'\n' {
                    send_line(&line, truncated);
                    line.clear();
                    truncated = false;
                } else if *byte != b'\r' {
                    if line.len() < CONSOLE_MAX_LINE_BYTES {
                        line.push(*byte);
                    } else {
                        truncated = true;
                    }
                }
            }
        }
        if !line.is_empty() || truncated {
            send_line(&line, truncated);
        }
    });
}

fn push_console_line(
    lines: &mut VecDeque<String>,
    bytes: &mut usize,
    max_lines: usize,
    line: String,
) {
    *bytes += line.len();
    lines.push_back(line);
    while lines.len() > max_lines || *bytes > CONSOLE_MAX_BYTES {
        let Some(removed) = lines.pop_front() else {
            break;
        };
        *bytes = bytes.saturating_sub(removed.len());
    }
}

fn read_toml<T>(path: &Path) -> Option<T>
where
    T: for<'de> Deserialize<'de>,
{
    fs::read_to_string(path)
        .ok()
        .and_then(|content| toml::from_str(&content).ok())
}

fn close_window_to_tray(
    app: &Entity<AppState>,
    view: &Entity<ClientView>,
    window: &mut Window,
    cx: &mut App,
) {
    if app.read(cx).tray_available() {
        app.update(cx, |state, _| {
            state.window_handle = None;
            state.active_view = None;
        });
        window.remove_window();
        return;
    }

    app.update(cx, |state, _| {
        state.error = Some(format!(
            "{TRAY_ERROR_PREFIX}; the window will stay open while it is restored."
        ));
    });
    view.update(cx, |state, cx| {
        state.show_close_confirmation = false;
        cx.notify();
    });
}

fn exit_application(app: &Entity<AppState>, cx: &mut App) {
    let window_handle = app.update(cx, |state, _| {
        state.exiting = true;
        state.active_view = None;
        state.stop_client();
        state.window_handle.take()
    });
    if let Some(handle) = window_handle {
        let _ = handle.update(cx, |_, window, _| window.remove_window());
    }
    cx.quit();
}

fn apply_close_choice(
    view: &Entity<ClientView>,
    action: CloseAction,
    window: &mut Window,
    cx: &mut App,
) {
    let (app, remember) = view.update(cx, |state, _| {
        state.show_close_confirmation = false;
        (state.app.clone(), state.remember_close_action)
    });
    if remember {
        app.update(cx, |state, _| {
            state.settings.close_action = action;
            state.persist_settings();
        });
    }
    match action {
        CloseAction::MinimizeToTray => close_window_to_tray(&app, view, window, cx),
        CloseAction::Exit => exit_application(&app, cx),
        CloseAction::Ask => {}
    }
}

fn open_or_focus_window(app: &Entity<AppState>, show_settings: bool, cx: &mut App) {
    let (existing_handle, existing_view) = {
        let state = app.read(cx);
        (state.window_handle, state.active_view.clone())
    };
    if let Some(handle) = existing_handle {
        let activated = handle.update(cx, |_, window, window_cx| {
            window_cx.activate(true);
            window.activate_window();
        });
        if activated.is_ok() {
            if show_settings {
                if let Some(view) = existing_view {
                    view.update(cx, |state, cx| {
                        state.show_settings = true;
                        cx.notify();
                    });
                }
            }
            return;
        }
        app.update(cx, |state, _| {
            state.window_handle = None;
            state.active_view = None;
        });
    }

    let bounds = Bounds::centered(None, size(px(1180.), px(760.)), cx);
    let mut created_view = None;
    let window_handle = cx
        .open_window(
            WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(bounds)),
                ..Default::default()
            },
            |window, cx| {
                window.set_window_title(APP_NAME);
                let view = cx.new(|cx| ClientView::new(app.clone(), show_settings, window, cx));
                created_view = Some(view.clone());
                let close_app = app.clone();
                let close_view = view.clone();
                window.on_window_should_close(cx, move |_, cx| {
                    let close_action = close_app.read(cx).settings.close_action;
                    match close_action {
                        CloseAction::Exit => {
                            close_app.update(cx, |state, _| {
                                state.exiting = true;
                                state.active_view = None;
                                state.window_handle = None;
                                state.stop_client();
                            });
                            cx.quit();
                            true
                        }
                        CloseAction::MinimizeToTray => {
                            if close_app.read(cx).tray_available() {
                                close_app.update(cx, |state, _| {
                                    state.window_handle = None;
                                    state.active_view = None;
                                });
                                true
                            } else {
                                close_app.update(cx, |state, _| {
                                    state.error = Some(format!(
                                        "{TRAY_ERROR_PREFIX}; the window will stay open while it is restored."
                                    ));
                                });
                                close_view.update(cx, |_, cx| cx.notify());
                                false
                            }
                        }
                        CloseAction::Ask => {
                            close_view.update(cx, |state, cx| {
                                if !state.show_close_confirmation {
                                    state.show_close_confirmation = true;
                                    cx.notify();
                                }
                            });
                            false
                        }
                    }
                });
                cx.new(|cx| Root::new(view, window, cx).font_family("Segoe UI"))
            },
        )
        .expect("Failed to open Rama Proxy window");
    let created_view = created_view.expect("Client view was not initialized");
    app.update(cx, |state, _| {
        state.window_handle = Some(window_handle.into());
        state.active_view = Some(created_view);
    });
    cx.activate(true);
    let _ = window_handle.update(cx, |_, window, _| window.activate_window());
}

fn write_file(path: &Path, content: String) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|error| error.to_string())?;
    }
    fs::write(path, content).map_err(|error| error.to_string())
}

fn app_data_dir() -> PathBuf {
    if let Ok(path) = std::env::var("APPDATA") {
        return PathBuf::from(path).join("rama-proxy");
    }
    std::env::var("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|_| {
            std::env::var("HOME")
                .map(PathBuf::from)
                .unwrap_or_else(|_| PathBuf::from("."))
                .join(".config")
        })
        .join("rama-proxy")
}

fn default_client_config_path() -> PathBuf {
    std::env::current_dir()
        .unwrap_or_else(|_| PathBuf::from("."))
        .join("config")
        .join("client.toml")
}

fn proxy_executable() -> PathBuf {
    let mut path = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("proxy-gui"));
    path.set_file_name(if cfg!(windows) {
        "proxy-core.exe"
    } else {
        "proxy-core"
    });
    path
}

fn create_tray_with_receiver() -> Result<(TrayHandle, Receiver<TrayCommand>), String> {
    let (sender, receiver) = mpsc::channel();
    let tray = tray::create_tray(sender)?;
    Ok((tray, receiver))
}

fn handle_tray_commands(receiver: Receiver<TrayCommand>, app: Entity<AppState>, cx: &mut App) {
    cx.spawn(async move |cx| {
        loop {
            cx.background_executor()
                .timer(Duration::from_millis(200))
                .await;
            let command = match receiver.try_recv() {
                Ok(command) => command,
                Err(TryRecvError::Empty) => continue,
                Err(TryRecvError::Disconnected) => break,
            };
            let should_continue = cx.update(|cx| match command {
                TrayCommand::Show => {
                    open_or_focus_window(&app, false, cx);
                    true
                }
                TrayCommand::ToggleClient => {
                    let (is_running, active_view) = {
                        let state = app.read(cx);
                        (state.process.is_some(), state.active_view.clone())
                    };
                    if is_running {
                        if let Some(view) = active_view {
                            view.update(cx, |state, cx| {
                                state.stop_client(cx);
                                cx.notify();
                            });
                        } else {
                            app.update(cx, |state, _| state.stop_client());
                        }
                    } else {
                        let start_failed = if let Some(view) = active_view {
                            view.update(cx, |state, cx| {
                                state.start_client(cx);
                                cx.notify();
                            });
                            app.read(cx).error.is_some()
                        } else {
                            !app.update(cx, |state, _| state.start_client_from_saved())
                        };
                        if start_failed {
                            open_or_focus_window(&app, true, cx);
                        }
                    }
                    true
                }
                TrayCommand::Quit => {
                    exit_application(&app, cx);
                    false
                }
            });
            if !should_continue {
                break;
            }
        }
    })
    .detach();
}

fn monitor_tray(app: Entity<AppState>, cx: &mut App) {
    cx.spawn(async move |cx| {
        loop {
            cx.background_executor().timer(TRAY_MONITOR_INTERVAL).await;
            let (should_continue, available) = cx.update(|cx| {
                let state = app.read(cx);
                (!state.exiting, state.tray_available())
            });
            if !should_continue {
                break;
            }
            if available {
                continue;
            }

            match create_tray_with_receiver() {
                Ok((tray, receiver)) => {
                    cx.update(|cx| {
                        let active_view = app.update(cx, |state, _| {
                            let had_tray_error = state
                                .error
                                .as_deref()
                                .is_some_and(|error| error.starts_with(TRAY_ERROR_PREFIX));
                            state.tray = Some(tray);
                            state.sync_tray_state();
                            if had_tray_error {
                                state.error = None;
                            }
                            state.active_view.clone()
                        });
                        if let Some(view) = active_view {
                            view.update(cx, |_, cx| cx.notify());
                        }
                        handle_tray_commands(receiver, app.clone(), cx);
                    });
                }
                Err(error) => {
                    let message = format!(
                        "{TRAY_ERROR_PREFIX}: {error}; the window will stay open while retrying."
                    );
                    cx.update(|cx| {
                        let active_view = app.update(cx, |state, _| {
                            if state.error.as_deref() != Some(message.as_str()) {
                                state.error = Some(message.clone());
                            }
                            state.active_view.clone()
                        });
                        if let Some(view) = active_view {
                            view.update(cx, |_, cx| cx.notify());
                        }
                        open_or_focus_window(&app, false, cx);
                    });
                }
            }
        }
    })
    .detach();
}

fn handle_console_output(receiver: Receiver<String>, app: Entity<AppState>, cx: &mut App) {
    cx.spawn(async move |cx| {
        loop {
            cx.background_executor()
                .timer(Duration::from_millis(150))
                .await;
            let lines = receiver.try_iter().collect::<Vec<_>>();
            cx.update(|cx| {
                let (changed, active_view) = app.update(cx, |state, _| {
                    let mut changed = state.refresh_process_state();
                    for line in lines {
                        state.append_console(line);
                        changed = true;
                    }
                    (changed, state.active_view.clone())
                });
                if changed {
                    if let Some(view) = active_view {
                        view.update(cx, |state, cx| {
                            if state.follow_console {
                                state.console_scroll_handle.scroll_to_bottom();
                            }
                            cx.notify();
                        });
                    }
                }
            });
        }
    })
    .detach();
}

fn main() {
    gpui_kit::application()
        .with_quit_mode(gpui_kit::QuitMode::Explicit)
        .with_assets(gpui_kit::assets::Assets)
        .run(|cx| {
            gpui_kit::init(cx);
            let cli_simplified =
                std::env::args().any(|arg| arg == "--tray" || arg == "--simplified");
            let (console_tx, console_rx) = mpsc::sync_channel(CONSOLE_CHANNEL_CAPACITY);
            let (tray, tray_rx, tray_error) = match create_tray_with_receiver() {
                Ok((tray, receiver)) => (Some(tray), Some(receiver), None),
                Err(error) => (
                    None,
                    None,
                    Some(format!(
                        "{TRAY_ERROR_PREFIX}: {error}; retrying automatically."
                    )),
                ),
            };
            let app = cx.new(|_| AppState::new(tray, console_tx));
            let (simplified_mode, tray_ready, has_error) = app.update(cx, |state, _| {
                if let Some(error) = tray_error {
                    state.error = Some(error);
                }
                if state.settings.auto_start_client {
                    state.start_client_from_saved();
                }
                (
                    state.settings.simplified_mode,
                    state.tray_available(),
                    state.error.is_some(),
                )
            });
            let start_windowless = (cli_simplified || simplified_mode) && tray_ready && !has_error;
            if !start_windowless {
                open_or_focus_window(&app, false, cx);
            }
            if let Some(receiver) = tray_rx {
                handle_tray_commands(receiver, app.clone(), cx);
            }
            monitor_tray(app.clone(), cx);
            handle_console_output(console_rx, app, cx);
        });
}

#[cfg(test)]
mod tests {
    use std::{collections::VecDeque, sync::mpsc};

    use super::{
        APP_NAME, CONSOLE_MAX_BYTES, CONSOLE_MAX_LINE_BYTES, ClientForm,
        default_client_config_path, push_console_line, spawn_console_reader, tray,
    };

    fn valid_form() -> ClientForm {
        ClientForm {
            client_id: "client-01".to_string(),
            ..ClientForm::default()
        }
    }

    #[test]
    fn client_id_is_required() {
        let mut form = valid_form();
        form.client_id.clear();

        assert!(form.to_config().unwrap_err().contains("client_id"));
    }

    #[test]
    fn server_address_requires_ip_and_non_zero_port() {
        let mut form = valid_form();
        form.server_addr = "proxy.example.com:19090".to_string();
        assert!(form.to_config().unwrap_err().contains("server_addr"));

        form.server_addr = "127.0.0.1:0".to_string();
        assert!(form.to_config().unwrap_err().contains("greater than 0"));
    }

    #[test]
    fn listener_ip_and_ports_are_required() {
        let mut form = valid_form();
        form.socks_bind.clear();
        assert!(form.to_config().unwrap_err().contains("socks5.bind"));

        form.socks_bind = "127.0.0.1".to_string();
        form.socks_port = "0".to_string();
        assert!(form.to_config().unwrap_err().contains("greater than 0"));

        form.socks_port = "1080".to_string();
        form.http_enabled = true;
        form.http_bind.clear();
        assert!(form.to_config().unwrap_err().contains("http_connect.bind"));

        form.http_bind = "127.0.0.1".to_string();
        form.http_port = "0".to_string();
        assert!(form.to_config().unwrap_err().contains("greater than 0"));
    }

    #[test]
    fn console_cache_discards_oldest_lines_at_configured_limit() {
        let mut lines = VecDeque::new();
        let mut bytes = 0;
        for line in ["one", "two", "three"] {
            push_console_line(&mut lines, &mut bytes, 2, line.to_string());
        }

        assert_eq!(lines.into_iter().collect::<Vec<_>>(), ["two", "three"]);
        assert_eq!(bytes, 8);
    }

    #[test]
    fn console_cache_has_a_hard_byte_limit() {
        let mut lines = VecDeque::new();
        let mut bytes = 0;
        push_console_line(
            &mut lines,
            &mut bytes,
            usize::MAX,
            "a".repeat(CONSOLE_MAX_BYTES),
        );
        push_console_line(&mut lines, &mut bytes, usize::MAX, "next".to_string());

        assert_eq!(lines.into_iter().collect::<Vec<_>>(), ["next"]);
        assert_eq!(bytes, 4);
    }

    #[test]
    fn console_reader_truncates_oversized_lines() {
        let (sender, receiver) = mpsc::sync_channel(1);
        spawn_console_reader(
            std::io::Cursor::new(vec![b'x'; CONSOLE_MAX_LINE_BYTES + 100]),
            "",
            sender,
        );
        let line = receiver.recv().unwrap();

        assert_eq!(line, format!("{} ... [truncated]", "x".repeat(8192)));
    }

    #[cfg(windows)]
    #[test]
    fn tray_icon_resource_can_be_created() {
        let (sender, _receiver) = mpsc::channel();
        let tray = tray::create_tray(sender).expect("tray icon resource must be loadable");
        assert!(tray.is_available());
        drop(tray);
    }

    #[cfg(windows)]
    #[test]
    fn tray_creation_failure_returns_error_cleanly() {
        let (sender, _receiver) = mpsc::channel();
        let err =
            tray::TrayHandle::new_with_icon_resource(APP_NAME, "nonexistent-icon-resource", sender)
                .err()
                .expect("missing tray icon resource must return an error");
        assert!(err.contains("LoadImageW"), "{err}");
    }

    #[test]
    fn client_config_uses_core_default_location() {
        assert_eq!(
            default_client_config_path(),
            std::env::current_dir()
                .unwrap()
                .join("config")
                .join("client.toml")
        );
    }
}
