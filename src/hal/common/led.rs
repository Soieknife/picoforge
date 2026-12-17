//! RS-Key LED 配置状态块的解析器。

/// 设备状态槽位的数量（空闲、处理中、触摸、启动）。
const N_STATUS: usize = 4;

/// 将 `EF_LED_CONF` 块解析为 `(steady, [(color, brightness); 4])`。
pub fn parse_led_block(data: &[u8]) -> Option<(bool, [(u8, u8); N_STATUS])> {
    if data.is_empty() {
        return None;
    }

    let stride = (data.len() - 1) / N_STATUS;
    if stride < 2 {
        return None;
    }

    // 颜色紧跟着可选的前导效果字节：当 stride >= 3（含效果字节）时，
    // 它们位于记录偏移 +1/+2；而无效果字节的 stride-2 块则从偏移 +0 开始就是颜色。
    let color_off = if stride >= 3 { 1 } else { 0 };
    let steady = data[0] != 0;
    let mut statuses = [(0u8, 0u8); N_STATUS];
    for (i, slot) in statuses.iter_mut().enumerate() {
        let base = 1 + stride * i + color_off;
        *slot = (*data.get(base)?, *data.get(base + 1)?);
    }

    Some((steady, statuses))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_current_17_byte_block() {
        // [steady, (effect, color, brightness, speed) × 4]
        let block = [
            0x01, // steady
            0x00, 0x02, 0x40, 0x00, // idle：绿色，亮度 0x40
            0x01, 0x03, 0x20, 0x05, // proc：蓝色，亮度 0x20
            0x02, 0x04, 0x10, 0x0F, // touch：黄色，亮度 0x10
            0x00, 0x01, 0x08, 0x00, // boot：红色，亮度 0x08
        ];
        let (steady, statuses) = parse_led_block(&block).unwrap();
        assert!(steady);
        assert_eq!(statuses, [(2, 0x40), (3, 0x20), (4, 0x10), (1, 0x08)]);
    }

    #[test]
    fn effect_byte_is_not_mistaken_for_colour() {
        // 回归测试：某个 17 字节块的效果字节与颜色不同。
        // 旧的 stride-2 解析会把效果字节误读为颜色。
        let mut block = [0u8; 17];
        block[0] = 0; // steady = false
        for i in 0..4 {
            block[1 + 4 * i] = 0x03; // 效果字节（会被误读为颜色）
            block[2 + 4 * i] = (i as u8) + 1; // 颜色 1..=4
            block[3 + 4 * i] = 0x11 * (i as u8 + 1); // 亮度
            block[4 + 4 * i] = 0x00; // 速度
        }
        let (steady, statuses) = parse_led_block(&block).unwrap();
        assert!(!steady);
        assert_eq!(statuses, [(1, 0x11), (2, 0x22), (3, 0x33), (4, 0x44)]);
    }

    #[test]
    fn parses_pre_speed_13_byte_block() {
        // [steady, (effect, color, brightness) × 4]
        let block = [
            0x00, // steady
            0x00, 0x02, 0x40, // idle
            0x00, 0x03, 0x20, // proc
            0x00, 0x04, 0x10, // touch
            0x00, 0x01, 0x08, // boot
        ];
        let (steady, statuses) = parse_led_block(&block).unwrap();
        assert!(!steady);
        assert_eq!(statuses, [(2, 0x40), (3, 0x20), (4, 0x10), (1, 0x08)]);
    }

    #[test]
    fn parses_pre_effect_9_byte_block() {
        // [steady, (color, brightness) × 4]
        let block = [
            0x01, // steady
            0x02, 0x40, // idle
            0x03, 0x20, // proc
            0x04, 0x10, // touch
            0x01, 0x08, // boot
        ];
        let (steady, statuses) = parse_led_block(&block).unwrap();
        assert!(steady);
        assert_eq!(statuses, [(2, 0x40), (3, 0x20), (4, 0x10), (1, 0x08)]);
    }

    #[test]
    fn rejects_blocks_too_short_for_four_statuses() {
        assert!(parse_led_block(&[]).is_none());
        assert!(parse_led_block(&[0x01]).is_none());
        assert!(parse_led_block(&[0x01, 0x02, 0x40, 0x03, 0x20, 0x04, 0x10, 0x01]).is_none());
    }
}
