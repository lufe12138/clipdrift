use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

const CROCKFORD_BASE32: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

struct MonotonicUlidState {
    last_ts_ms: u64,
    last_rand: u128, // 仅使用低 80 bit
}

static ULID_STATE: Mutex<MonotonicUlidState> = Mutex::new(MonotonicUlidState {
    last_ts_ms: 0,
    last_rand: 0,
});

/// 返回当前 Unix 毫秒时间戳。
pub fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// 生成 26 字符单调递增 ULID（48-bit 时间戳 + 80-bit 安全随机数）。
pub fn generate_event_id() -> String {
    generate_event_id_at(now_unix_ms())
}

fn generate_event_id_at(ts_ms: u64) -> String {
    let ts_masked = ts_ms & ((1u64 << 48) - 1);
    let mut state = ULID_STATE
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());

    let rand80 = if ts_masked <= state.last_ts_ms {
        let next = state.last_rand.wrapping_add(1) & ((1u128 << 80) - 1);
        state.last_rand = next;
        next
    } else {
        let fresh = random_u80();
        state.last_ts_ms = ts_masked;
        state.last_rand = fresh;
        fresh
    };
    let final_ts = state.last_ts_ms;
    drop(state);

    encode_ulid(final_ts, rand80)
}

/// 生成本机唯一设备 ID，例如 `dev-8f3c1a2e4b907d112233445566778899`。
pub fn generate_device_id() -> String {
    let mut bytes = [0u8; 16];
    fill_random_bytes(&mut bytes);
    let mut out = String::with_capacity(4 + 32);
    out.push_str("dev-");
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// 生成指定长度的密码学安全随机字节。
pub fn fill_random_bytes(dest: &mut [u8]) {
    getrandom::fill(dest).expect("operating system CSPRNG failed");
}

fn random_u80() -> u128 {
    let mut bytes = [0u8; 10];
    fill_random_bytes(&mut bytes);
    let mut val = 0u128;
    for b in bytes {
        val = (val << 8) | u128::from(b);
    }
    val
}

fn encode_ulid(ts_ms: u64, rand80: u128) -> String {
    let mut out = [0u8; 26];

    // 前 10 字符编码 48-bit 毫秒时间戳（高位到低位，每字符 5 bit）
    let mut ts = ts_ms;
    for slot in out[..10].iter_mut().rev() {
        *slot = CROCKFORD_BASE32[(ts & 0x1f) as usize];
        ts >>= 5;
    }

    // 后 16 字符编码 80-bit 随机数
    let mut r = rand80;
    for slot in out[10..26].iter_mut().rev() {
        *slot = CROCKFORD_BASE32[(r & 0x1f) as usize];
        r >>= 5;
    }

    String::from_utf8(out.to_vec()).expect("Crockford Base32 is always ASCII")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ulid_is_26_chars_and_monotonic_within_same_millisecond() {
        let a = generate_event_id_at(1_766_913_600_123);
        let b = generate_event_id_at(1_766_913_600_123);
        let c = generate_event_id_at(1_766_913_600_124);
        assert_eq!(a.len(), 26);
        assert_eq!(b.len(), 26);
        assert_eq!(c.len(), 26);
        assert!(b > a);
        assert!(c > b);
    }

    #[test]
    fn device_id_format_is_stable() {
        let id = generate_device_id();
        assert!(id.starts_with("dev-"));
        assert_eq!(id.len(), 36);
    }
}
