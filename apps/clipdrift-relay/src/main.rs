use std::net::SocketAddr;
use std::time::Duration;

use clipdrift_relay::{RelayAppState, RelayServerConfig, build_router};
use tokio::net::TcpListener;

#[tokio::main]
async fn main() {
    let config = match RelayServerConfig::from_env() {
        Ok(cfg) => cfg,
        Err(err) => {
            eprintln!("启动失败：{err}");
            eprintln!("示例：CLIPDRIFT_TOKEN=your-secret-token clipdrift-relay");
            std::process::exit(1);
        }
    };

    let bind_raw = std::env::var("CLIPDRIFT_BIND").unwrap_or_else(|_| "0.0.0.0:8787".to_owned());
    let addr: SocketAddr = match bind_raw.parse() {
        Ok(a) => a,
        Err(err) => {
            eprintln!("CLIPDRIFT_BIND 地址无效（{bind_raw}）：{err}");
            std::process::exit(1);
        }
    };

    let room_count = config.rooms.len();
    let max_blob_mib = config.max_blob_bytes / (1024 * 1024);
    let ttl_secs = config.blob_ttl.as_secs();

    let state = RelayAppState::new(config);
    let sweeper_state = state.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(60));
        loop {
            interval.tick().await;
            sweeper_state.sweep_expired_blobs();
        }
    });

    let app = build_router(state);
    let listener = match TcpListener::bind(addr).await {
        Ok(l) => l,
        Err(err) => {
            eprintln!("监听 {addr} 失败：{err}");
            std::process::exit(1);
        }
    };

    println!(
        "clipdrift-relay v{} 已启动：监听 http://{addr}（房间数 {room_count}，单文件上限 {max_blob_mib} MiB，大文件内存 TTL {ttl_secs}s，零数据库零明文）",
        env!("CARGO_PKG_VERSION")
    );

    if let Err(err) = axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
    {
        eprintln!("中继服务运行异常退出：{err}");
        std::process::exit(1);
    }
}

async fn shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
    println!("收到退出信号，正在优雅关闭 clipdrift-relay...");
}
