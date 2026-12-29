// Windows 正式版隐藏控制台窗口，仅展示原生设置中心窗口
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod handlers;
mod platform;
mod rpc;
mod uninstall;

use std::borrow::Cow;
use std::io::Cursor;
use std::sync::Arc;
use std::thread;

use clipdrift_core::{LogLevel, app_data_dir, install_panic_log_hook, log_event};
use tao::dpi::LogicalSize;
use tao::event::{Event, WindowEvent};
use tao::event_loop::{ControlFlow, EventLoopBuilder};
#[cfg(target_os = "windows")]
use tao::platform::windows::WindowBuilderExtWindows;
use tao::window::{Icon, WindowBuilder};
use wry::http::{Response, StatusCode, header};
use wry::{WebContext, WebViewBuilder};

use crate::handlers::{UiAppState, handle_rpc_async};
use crate::rpc::{UiHostEvent, UiRpcRequest, build_push_script, build_reply_script};

const INDEX_HTML: &str = include_str!("../ui/index.html");
const STYLES_CSS: &str = include_str!("../ui/styles.css");
const APP_JS: &str = include_str!("../ui/app.js");
const LOGO_PNG: &[u8] = include_bytes!("../../../assets/logo.png");

fn app_entry_url() -> &'static str {
    #[cfg(target_os = "windows")]
    {
        "http://clipdrift.localhost/index.html"
    }
    #[cfg(not(target_os = "windows"))]
    {
        "clipdrift://localhost/index.html"
    }
}

fn parse_initial_tab_from_args() -> String {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--tab"
            && let Some(tab) = args.get(i + 1)
        {
            return tab.clone();
        }
        if args[i] == "--diagnostics" {
            return "diagnostics".to_owned();
        }
        i += 1;
    }
    "channel".to_owned()
}

fn decode_logo_rgba() -> Option<(Vec<u8>, u32, u32)> {
    let decoder = png::Decoder::new(Cursor::new(LOGO_PNG));
    let mut reader = decoder.read_info().ok()?;
    let mut buf = vec![0u8; reader.output_buffer_size()?];
    let info = reader.next_frame(&mut buf).ok()?;
    let rgba = match info.color_type {
        png::ColorType::Rgba => buf[..info.buffer_size()].to_vec(),
        png::ColorType::Rgb => {
            let mut out = Vec::with_capacity((info.width * info.height * 4) as usize);
            for &[r, g, b] in buf[..info.buffer_size()].as_chunks::<3>().0 {
                out.extend_from_slice(&[r, g, b, 255]);
            }
            out
        }
        _ => return None,
    };
    Some((rgba, info.width, info.height))
}

fn downsample_rgba(src: &[u8], src_w: u32, src_h: u32, dst_size: u32) -> Vec<u8> {
    let mut out = vec![0u8; (dst_size * dst_size * 4) as usize];
    for dy in 0..dst_size {
        let y0 = (dy * src_h) / dst_size;
        let y1 = (((dy + 1) * src_h) / dst_size).max(y0 + 1).min(src_h);
        for dx in 0..dst_size {
            let x0 = (dx * src_w) / dst_size;
            let x1 = (((dx + 1) * src_w) / dst_size).max(x0 + 1).min(src_w);
            let (mut sr, mut sg, mut sb, mut sa, mut cnt) = (0u64, 0u64, 0u64, 0u64, 0u64);
            for sy in y0..y1 {
                for sx in x0..x1 {
                    let i = ((sy * src_w + sx) * 4) as usize;
                    let a = u64::from(src[i + 3]);
                    sr += u64::from(src[i]) * a;
                    sg += u64::from(src[i + 1]) * a;
                    sb += u64::from(src[i + 2]) * a;
                    sa += a;
                    cnt += 1;
                }
            }
            let out_i = ((dy * dst_size + dx) * 4) as usize;
            if sa > 0 && cnt > 0 {
                out[out_i] = (sr / sa).min(255) as u8;
                out[out_i + 1] = (sg / sa).min(255) as u8;
                out[out_i + 2] = (sb / sa).min(255) as u8;
                out[out_i + 3] = (sa / cnt).min(255) as u8;
            }
        }
    }
    out
}

fn load_window_icons() -> (Option<Icon>, Option<Icon>) {
    let Some((rgba, w, h)) = decode_logo_rgba() else {
        return (None, None);
    };
    let small = Icon::from_rgba(downsample_rgba(&rgba, w, h, 32), 32, 32).ok();
    let big = Icon::from_rgba(downsample_rgba(&rgba, w, h, 64), 64, 64).ok();
    (small, big)
}

fn empty_response() -> Response<Cow<'static, [u8]>> {
    Response::new(Cow::Borrowed(b"".as_slice()))
}

fn handle_custom_protocol(request: wry::http::Request<Vec<u8>>) -> Response<Cow<'static, [u8]>> {
    let path = request.uri().path();
    let asset: Option<(&'static str, &'static [u8])> = match path {
        "/" | "/index.html" => Some(("text/html; charset=utf-8", INDEX_HTML.as_bytes())),
        "/styles.css" => Some(("text/css; charset=utf-8", STYLES_CSS.as_bytes())),
        "/app.js" => Some(("application/javascript; charset=utf-8", APP_JS.as_bytes())),
        "/logo.png" => Some(("image/png", LOGO_PNG)),
        _ => None,
    };

    if let Some((mime, bytes)) = asset {
        return Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, mime)
            .header(header::CACHE_CONTROL, "no-store")
            .body(Cow::Borrowed(bytes))
            .unwrap_or_else(|_| empty_response());
    }

    Response::builder()
        .status(StatusCode::NOT_FOUND)
        .body(Cow::Borrowed(b"Not Found".as_slice()))
        .unwrap_or_else(|_| empty_response())
}

fn main() {
    install_panic_log_hook("clipdrift-ui");
    let initial_tab = parse_initial_tab_from_args();
    log_event(
        "clipdrift-ui",
        LogLevel::Info,
        &format!(
            "设置中心启动 v{} ({}/{}, tab={})",
            env!("CARGO_PKG_VERSION"),
            std::env::consts::OS,
            std::env::consts::ARCH,
            initial_tab
        ),
    );

    let state = Arc::new(UiAppState::load(initial_tab));
    let event_loop = EventLoopBuilder::<UiHostEvent>::with_user_event().build();
    let proxy = event_loop.create_proxy();

    let mut win_builder = WindowBuilder::new()
        .with_title("ClipDrift 设置中心")
        .with_inner_size(LogicalSize::new(980.0, 680.0))
        .with_min_inner_size(LogicalSize::new(780.0, 560.0));

    let (small_icon, big_icon) = load_window_icons();
    if let Some(icon) = small_icon {
        win_builder = win_builder.with_window_icon(Some(icon));
    }
    #[cfg(target_os = "windows")]
    if let Some(icon) = big_icon {
        win_builder = win_builder.with_taskbar_icon(Some(icon));
    }
    #[cfg(not(target_os = "windows"))]
    let _ = big_icon;

    let window = win_builder
        .build(&event_loop)
        .expect("创建 ClipDrift 设置窗口失败");

    platform::install_standard_menu();

    let webview_dir_name = if cfg!(target_os = "macos") {
        "webview"
    } else {
        "webview2"
    };
    let webview_data_dir = app_data_dir()
        .unwrap_or_else(|_| std::env::temp_dir().join("clipdrift"))
        .join(webview_dir_name);
    let mut web_context = WebContext::new(Some(webview_data_dir));

    let ipc_state = Arc::clone(&state);
    let ipc_proxy = proxy.clone();

    let webview = WebViewBuilder::new_with_web_context(&mut web_context)
        .with_custom_protocol("clipdrift".into(), move |_id, request| {
            handle_custom_protocol(request)
        })
        .with_ipc_handler(move |msg| {
            let raw = msg.into_body();
            let Ok(req) = serde_json::from_str::<UiRpcRequest>(&raw) else {
                return;
            };
            let worker_state = Arc::clone(&ipc_state);
            let worker_proxy = ipc_proxy.clone();
            let _ = thread::Builder::new()
                .name(format!("clipdrift-ui-rpc-{}", req.id))
                .spawn(move || {
                    handle_rpc_async(&worker_state, req, worker_proxy);
                });
        })
        .with_url(app_entry_url())
        .build(&window)
        .expect("初始化系统原生 WebView 失败");

    event_loop.run(move |event, _, control_flow| {
        *control_flow = ControlFlow::Wait;
        match event {
            Event::WindowEvent {
                event: WindowEvent::CloseRequested,
                ..
            } => {
                // 架构铁律：关闭设置窗口即彻底退出进程，释放全部 WebView 内存（日常 0 MB）
                *control_flow = ControlFlow::Exit;
            }
            Event::UserEvent(UiHostEvent::RpcReply(resp)) => {
                if let Some(script) = build_reply_script(&resp) {
                    let _ = webview.evaluate_script(&script);
                }
            }
            Event::UserEvent(UiHostEvent::Push(ev)) => {
                if let Some(script) = build_push_script(&ev) {
                    let _ = webview.evaluate_script(&script);
                }
            }
            Event::UserEvent(UiHostEvent::ExitApp) => {
                *control_flow = ControlFlow::Exit;
                // macOS 上切到后台（如打开 Finder 挂载 DMG）时 ControlFlow::Exit 可能延迟退出，直接退出进程立刻释放 .app 与 WebKit 子进程
                #[cfg(target_os = "macos")]
                std::process::exit(0);
            }
            _ => {}
        }
    });
}
