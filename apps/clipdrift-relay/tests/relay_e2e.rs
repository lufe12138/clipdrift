use std::collections::HashMap;
use std::time::{Duration, Instant};

use clipdrift_core::{
    ClipboardObservation, ClipboardPayload, DriftEngine, LocalDecision, PrivacyPolicy,
    RemoteMetaDecision, SecretString, SkipReason, fill_random_bytes,
};
use clipdrift_crypto::{
    MasterKey, decode_kdf_salt, decrypt_envelope, encrypt_payload, generate_kdf_salt,
};
use clipdrift_relay::{RelayAppState, RelayServerConfig, build_router};
use clipdrift_transport::{
    PollHeadResult, RelayPushEvent, RelayTransport, SyncTransport, TransportError,
};
use tokio::net::TcpListener;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn relay_dual_client_realtime_text_png_and_anti_echo() {
    let mut rooms = HashMap::new();
    rooms.insert("main".to_owned(), "super-secret-relay-token".to_owned());

    let state = RelayAppState::new(RelayServerConfig {
        rooms,
        max_blob_bytes: 12 * 1024 * 1024,
        blob_ttl: Duration::from_secs(300),
    });

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind local relay");
    let addr = listener.local_addr().expect("local addr");
    let base_url = format!("http://{addr}");

    let server_task = tokio::spawn(async move {
        let _ = axum::serve(listener, build_router(state)).await;
    });

    // 在独立阻塞线程运行纯同步客户端（验证 clipdriftd 的零 tokio 传输路径）
    let test_result = tokio::task::spawn_blocking(move || {
        let pass = SecretString::new("shared-e2ee-passphrase-2026");
        let salt = generate_kdf_salt();
        let key_a = MasterKey::derive(&pass, &salt).expect("derive a");

        // 1) 错误 Token 必须被 HTTP 401 拒收且 WS 触发 AuthFailed 熔断
        let bad_client = RelayTransport::new(
            &base_url,
            "main",
            SecretString::new("wrong-token"),
            "dev-bad",
            30,
        )
        .expect("bad relay client");
        assert!(matches!(
            bad_client.test_connection(),
            Err(TransportError::AuthFailed { status: 401, .. })
        ));
        let (mut bad_sub, bad_rx) = bad_client.spawn_subscriber();
        let bad_ev = bad_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("receive bad auth event");
        assert!(matches!(bad_ev, RelayPushEvent::AuthFailed(_)));
        bad_sub.shutdown();

        // 2) 建立正常双客户端：Mac (A) 与 Windows (B)
        let client_a = RelayTransport::new(
            &base_url,
            "main",
            SecretString::new("super-secret-relay-token"),
            "dev-mac-a",
            30,
        )
        .expect("client a");
        let client_b = RelayTransport::new(
            &base_url,
            "main",
            SecretString::new("super-secret-relay-token"),
            "dev-win-b",
            30,
        )
        .expect("client b");

        assert!(client_a.test_connection().is_ok());
        assert_eq!(client_b.poll_head(None).expect("initial empty"), PollHeadResult::Empty);

        let mut engine_a = DriftEngine::new("dev-mac-a", PrivacyPolicy::default());
        let mut engine_b = DriftEngine::new("dev-win-b", PrivacyPolicy::default());

        let (mut sub_b, rx_b) = client_b.spawn_subscriber();
        let connected = rx_b
            .recv_timeout(Duration::from_secs(5))
            .expect("client b connected");
        assert!(matches!(
            connected,
            RelayPushEvent::Connected { is_reconnect: false }
        ));

        // 3) Mac 复制纯文本 -> 1 秒内实时推送到 Windows，并验证防回环零互传
        let text_payload = ClipboardPayload::text("实时推送测试\r\n第二行");
        let LocalDecision::Upload(to_upload) = engine_a.evaluate_local_change(
            &ClipboardObservation::default(),
            text_payload.clone(),
            Instant::now(),
        ) else {
            panic!("expected upload");
        };
        let text_pkg =
            encrypt_payload(&key_a, &salt, "dev-mac-a", "Lufe-MacBook", &to_upload).expect("enc");
        let start = Instant::now();
        client_a.upload_package(&text_pkg).expect("upload text");

        let pushed_meta = match rx_b
            .recv_timeout(Duration::from_secs(2))
            .expect("realtime ws push")
        {
            RelayPushEvent::HeadReceived(meta) => *meta,
            other => panic!("unexpected ws event: {other:?}"),
        };
        assert!(
            start.elapsed() < Duration::from_secs(1),
            "relay push latency exceeded 1s"
        );

        let remote_salt = decode_kdf_salt(&pushed_meta.kdf_salt_b64).expect("decode salt");
        let key_b = MasterKey::derive(&pass, &remote_salt).expect("derive b");
        assert_eq!(
            engine_b.evaluate_remote_meta(&pushed_meta, Some(key_b.fingerprint())),
            RemoteMetaDecision::Accept
        );
        let dec_text = decrypt_envelope(&key_b, &pushed_meta, None).expect("dec text");
        assert_eq!(dec_text.payload, text_payload);

        // 写入 Windows 剪贴板前登记防回环，模拟 Windows 系统立刻触发回环（且换行被改写）
        engine_b.register_remote_pending_apply(
            dec_text.event_id,
            &dec_text.payload,
            Instant::now(),
        );
        let echo_check = engine_b.evaluate_local_change(
            &ClipboardObservation::default(),
            ClipboardPayload::text("实时推送测试\n第二行"),
            Instant::now(),
        );
        assert_eq!(echo_check, LocalDecision::Skip(SkipReason::EchoSuppressed));

        // 4) Mac 复制大 PNG 截图（> 64 KiB 走 blob）-> Windows 秒级接收并解密校验像素
        let mut rgba = vec![0u8; 180 * 180 * 4];
        fill_random_bytes(&mut rgba);
        let img_payload = ClipboardPayload::from_rgba8(180, 180, &rgba).expect("png");
        let img_pkg = encrypt_payload(&key_a, &salt, "dev-mac-a", "Lufe-MacBook", &img_payload)
            .expect("enc img");
        let img_blob_name = img_pkg.meta.blob_name.clone().expect("blob name");
        client_a.upload_package(&img_pkg).expect("upload img");

        let pushed_img_meta = match rx_b
            .recv_timeout(Duration::from_secs(2))
            .expect("realtime img ws push")
        {
            RelayPushEvent::HeadReceived(meta) => *meta,
            other => panic!("unexpected ws event: {other:?}"),
        };
        let blob = client_b
            .download_blob(
                pushed_img_meta.blob_name.as_deref().unwrap(),
                12 * 1024 * 1024,
            )
            .expect("download img blob");
        let dec_img = decrypt_envelope(&key_b, &pushed_img_meta, Some(&blob)).expect("dec img");
        assert_eq!(dec_img.payload, img_payload);

        // 5) Mac 再传小文本后，服务端必须释放旧的大图片 blob 槽位（仅保留最新一条）
        let text_pkg2 = encrypt_payload(
            &key_a,
            &salt,
            "dev-mac-a",
            "Lufe-MacBook",
            &ClipboardPayload::text("newer text clears old blob"),
        )
        .expect("enc text2");
        client_a.upload_package(&text_pkg2).expect("upload text2");

        assert!(matches!(
            client_b.download_blob(&img_blob_name, 12 * 1024 * 1024),
            Err(TransportError::NotFound(_))
        ));

        sub_b.shutdown();
    })
    .await;

    server_task.abort();
    test_result.expect("relay e2e blocking task panicked");
}
