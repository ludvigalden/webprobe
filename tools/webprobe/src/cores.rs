/// A `cores` spelling in integer millicores, fractional millicores
/// rounded up, saturated at u64::MAX; negative spellings stay negative.
/// `None` for a spelling outside the schema's number grammar.
pub(crate) fn millicores(spelling: &str) -> Option<i128> {
    let (negative, rest) = match spelling.as_bytes().first() {
        Some(b'+') => (false, &spelling[1..]),
        Some(b'-') => (true, &spelling[1..]),
        _ => (false, spelling),
    };
    let (digits, shift) = if let Some(hex) = rest.strip_prefix("0x") {
        (digit_vec(hex, 16)?, 0)
    } else if let Some(octal) = rest.strip_prefix("0o") {
        (digit_vec(octal, 8)?, 0)
    } else if let Some(binary) = rest.strip_prefix("0b") {
        (digit_vec(binary, 2)?, 0)
    } else {
        decimal_digits(rest)?
    };
    if digits.is_empty() {
        return Some(0);
    }
    let power = shift.checked_add(3)?;
    let (floor_m, ceil_m) = magnitude(&digits, power);
    Some(if negative {
        -i128::try_from(floor_m.unwrap_or(u128::MAX)).unwrap_or(i128::MAX)
    } else {
        i128::try_from(ceil_m.unwrap_or(u128::MAX))
            .unwrap_or(i128::MAX)
            .min(i128::from(u64::MAX))
    })
}

/// The floor and ceiling of `|value| · 1000` for `value` = digits ·
/// 10^shift with no leading zero; `None` marks a magnitude at or above
/// u128, which every caller treats as saturating.
fn magnitude(digits: &[u8], shift: i32) -> (Option<u128>, Option<u128>) {
    if shift >= 0 {
        if i64::from(shift) + digits.len() as i64 > 40 {
            return (None, None);
        }
        match integer(digits) {
            None => (None, None),
            Some(value) => {
                let scaled = pow10(shift as u32).and_then(|p| value.checked_mul(p));
                let exact = Some(scaled.unwrap_or(u128::MAX));
                (exact, exact)
            }
        }
    } else {
        let cut = usize::try_from(-i64::from(shift)).unwrap_or(usize::MAX);
        if cut >= digits.len() {
            // |value| is in (0, 1), so a thousandth of it is too.
            return (Some(0), Some(1));
        }
        if digits.len() - cut > 40 {
            return (None, None);
        }
        match integer(&digits[..digits.len() - cut]) {
            None => (None, None),
            Some(quotient) => {
                let rest = !digits[digits.len() - cut..].iter().all(|&d| d == 0);
                (Some(quotient), Some(quotient + u128::from(rest)))
            }
        }
    }
}

/// The digit run as an integer, `None` once it leaves u128. The run
/// must be short enough that the loop is bounded.
fn integer(digits: &[u8]) -> Option<u128> {
    let mut value: u128 = 0;
    for &digit in digits {
        value = value.checked_mul(10)?.checked_add(u128::from(digit))?;
    }
    Some(value)
}

/// Ten to the `power`, `None` once it leaves u128.
fn pow10(power: u32) -> Option<u128> {
    let mut out: u128 = 1;
    for _ in 0..power {
        out = out.checked_mul(10)?;
    }
    Some(out)
}

/// A digit run in base `radix`, separators skipped. `None` for a run
/// outside the grammar or an empty run.
fn digit_vec(text: &str, radix: u8) -> Option<Vec<u8>> {
    let mut digits = Vec::new();
    for byte in text.bytes() {
        let digit = match byte {
            b'_' => continue,
            b'0'..=b'9' => byte - b'0',
            b'a'..=b'f' => byte - b'a' + 10,
            _ => return None,
        };
        if digit >= radix {
            return None;
        }
        digits.push(digit);
    }
    if digits.is_empty() {
        return None;
    }
    Some(digits)
}

/// A decimal spelling's significant digits and decimal exponent: the
/// value is the digits · 10^shift. `None` for a spelling outside the
/// grammar.
fn decimal_digits(rest: &str) -> Option<(Vec<u8>, i32)> {
    let (mantissa, exponent) = match rest.split_once(['e', 'E']) {
        Some((mantissa, exponent)) => (mantissa, exponent_of(exponent)?),
        None => (rest, 0),
    };
    let (int_part, frac_part) = match mantissa.split_once('.') {
        Some((int_part, frac_part)) => (int_part, frac_part),
        None => (mantissa, ""),
    };
    let mut digits = digit_vec(int_part, 10)?;
    // The fraction is optional and, when written, always non-empty;
    // only an absent one leaves this run empty.
    if !frac_part.is_empty() {
        digits.extend(digit_vec(frac_part, 10)?);
    }
    let shift = exponent.checked_sub(i32::try_from(frac_part.len()).ok()?)?;
    let first = digits.iter().position(|&digit| digit != 0);
    let digits = match first {
        Some(first) => digits.split_off(first),
        None => Vec::new(),
    };
    Some((digits, shift))
}

/// An exponent's signed value, capped at ±10 000: beyond that every
/// conversion saturates anyway.
fn exponent_of(text: &str) -> Option<i32> {
    let (negative, digits) = match text.as_bytes().first() {
        Some(b'+') => (false, &text[1..]),
        Some(b'-') => (true, &text[1..]),
        _ => (false, text),
    };
    let mut value: u32 = 0;
    let mut count = 0;
    for byte in digits.bytes() {
        match byte {
            b'_' => continue,
            b'0'..=b'9' => {
                count += 1;
                value = value
                    .saturating_mul(10)
                    .saturating_add(u32::from(byte - b'0'));
            }
            _ => return None,
        }
    }
    if count == 0 {
        return None;
    }
    let magnitude = value.min(10_000) as i32;
    Some(if negative { -magnitude } else { magnitude })
}
