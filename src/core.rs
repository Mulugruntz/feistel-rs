//! Reusable deterministic Feistel cipher and identifier format.

use std::collections::{HashMap, HashSet};
use std::fmt;

use hmac::{Hmac, Mac};
use num_bigint::BigUint;
use num_traits::{One, ToPrimitive, Zero};
use sha2::Sha256;

/// Settings that define an identifier format.
///
/// Keep every setting, especially `secret_key`, unchanged to decode identifiers
/// created with this format. Chunk widths are ordered from the most-significant
/// chunk to the least-significant chunk.
#[derive(Clone)]
pub struct Config {
    /// Bit width of each chunk, in most-significant-first order.
    ///
    /// The list must be nonempty and its total must be positive and even.
    pub chunk_bits: Vec<usize>,
    /// Distinct Unicode code points used as the output alphabet.
    ///
    /// Must contain at least two code points. Surrogate values are allowed.
    pub alphabet: Vec<u32>,
    /// Number of alphabet code points in an encoded identifier.
    ///
    /// Must be at least four, and the alphabet raised to this length must have
    /// enough capacity for the entire block described by `chunk_bits`.
    pub output_length: usize,
    /// Secret key used by the deterministic round function.
    ///
    /// This value is redacted from the `Debug` representation.
    pub secret_key: Vec<u8>,
    /// Number of Feistel rounds; valid values are from 4 through 99.
    pub rounds: u8,
    /// Human-readable label copied into capacity reports; do not put secrets here.
    pub description: String,
    /// Utilization ratio at which warning-level capacity reports begin.
    ///
    /// Must be positive and no greater than `chunk_error_ratio`.
    pub chunk_warn_ratio: f64,
    /// Utilization ratio at which error-level capacity reports begin.
    ///
    /// Must be at most 1.0 and no less than `chunk_warn_ratio`.
    pub chunk_error_ratio: f64,
}

impl fmt::Debug for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Config")
            .field("chunk_bits", &self.chunk_bits)
            .field("alphabet", &self.alphabet)
            .field("output_length", &self.output_length)
            .field("secret_key", &"[REDACTED]")
            .field("rounds", &self.rounds)
            .field("description", &self.description)
            .field("chunk_warn_ratio", &self.chunk_warn_ratio)
            .field("chunk_error_ratio", &self.chunk_error_ratio)
            .finish()
    }
}

/// Errors for invalid settings or inputs.
///
/// Error values never include secret key material.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// A format setting violates a configuration requirement.
    InvalidConfig(&'static str),
    /// Another format already uses the same output-length and chunk-count key.
    DuplicateConfig {
        /// Number of code points in the identifier.
        output_length: usize,
        /// Number of integer chunks in the format.
        num_chunks: usize,
    },
    /// No format is registered for the requested output length and chunk count.
    MissingConfig {
        /// Number of code points in the identifier.
        output_length: usize,
        /// Number of integer chunks in the format.
        num_chunks: usize,
    },
    /// An input integer does not fit the width assigned to its chunk.
    ChunkOutOfRange {
        /// Zero-based chunk position in most-significant-first order.
        index: usize,
        /// Configured bit width of the chunk.
        width: usize,
    },
    /// An encoded code point does not occur in the selected alphabet.
    InvalidCharacter {
        /// Zero-based position in the encoded identifier.
        index: usize,
        /// Unicode code point found at that position.
        code_point: u32,
    },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(message) => write!(f, "Invalid Feistel configuration: {message}."),
            Self::DuplicateConfig {
                output_length,
                num_chunks,
            } => write!(
                f,
                "A format with output length {output_length} and {num_chunks} chunks is already registered."
            ),
            Self::MissingConfig {
                output_length,
                num_chunks,
            } => write!(
                f,
                "No format is registered for output length {output_length} and {num_chunks} chunks."
            ),
            Self::ChunkOutOfRange { index, width } => write!(
                f,
                "Chunk at position {index} (zero-based, most-significant first) does not fit its configured width of {width} bits."
            ),
            Self::InvalidCharacter { index, code_point } => write!(
                f,
                "Invalid character U+{code_point:04X} at position {index} (zero-based) is not in the selected alphabet."
            ),
        }
    }
}

impl std::error::Error for Error {}

/// Log severity assigned to a [`CapacityEvent`].
///
/// `Error` describes the configured capacity threshold only. It is not by
/// itself an [`Error`] from the cipher and does not necessarily prevent encoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    /// The chunk reached the warning threshold but not the error threshold.
    Warning,
    /// The chunk reached the error threshold.
    Error,
}

/// Diagnostic capacity report for one input chunk.
///
/// The report is produced when the chunk reaches or exceeds a configured
/// utilization threshold. Utilization is `value / 2^width`; if both configured
/// thresholds are reached, only the error-severity report is produced. Reports
/// are passed to the encoding callback before chunk-width validation, so an
/// error-severity report can be followed by an out-of-range error. A report is
/// not itself an encoding error.
#[derive(Debug, Clone, PartialEq)]
pub struct CapacityEvent {
    /// Zero-based chunk position in most-significant-first order.
    pub index: usize,
    /// Nonnegative input integer for this chunk.
    pub value: BigUint,
    /// Configured bit width of this chunk.
    pub width: usize,
    /// Chunk value divided by `2^width`.
    pub utilization: f64,
    /// Configured ratio that triggered this report.
    pub threshold: f64,
    /// Human-readable configuration label copied from [`Config::description`].
    pub description: String,
    /// Threshold severity; this is diagnostic and independent of encode success.
    pub severity: Severity,
}

impl Config {
    pub(crate) fn validate(&self) -> Result<(), Error> {
        if self.chunk_bits.is_empty() {
            return Err(Error::InvalidConfig("chunk_bits must not be empty"));
        }
        let bits = self
            .chunk_bits
            .iter()
            .try_fold(0usize, |a, b| a.checked_add(*b))
            .ok_or(Error::InvalidConfig("total width overflow"))?;
        if bits == 0 || bits % 2 != 0 {
            return Err(Error::InvalidConfig(
                "total width must be positive and even",
            ));
        }
        if self.alphabet.len() < 2
            || self.alphabet.iter().any(|&c| c > 0x10ffff)
            || self.alphabet.iter().copied().collect::<HashSet<_>>().len() != self.alphabet.len()
        {
            return Err(Error::InvalidConfig(
                "alphabet must contain distinct Unicode code points",
            ));
        }
        if self.output_length < 4 {
            return Err(Error::InvalidConfig("output length must be at least four"));
        }
        if !(4..=99).contains(&self.rounds) {
            return Err(Error::InvalidConfig("rounds must be between 4 and 99"));
        }
        if !(self.chunk_warn_ratio > 0.0
            && self.chunk_warn_ratio <= self.chunk_error_ratio
            && self.chunk_error_ratio <= 1.0)
        {
            return Err(Error::InvalidConfig("invalid capacity ratios"));
        }
        // Compare exactly without allocating an integer sized by the width.
        let base = BigUint::from(self.alphabet.len());
        let mut capacity = BigUint::one();
        for _ in 0..self.output_length {
            capacity *= &base;
            if capacity.bits() > bits as u64 {
                return Ok(());
            }
        }
        Err(Error::InvalidConfig("alphabet has insufficient capacity"))
    }
}

/// A collection of configurations selected by output length and chunk count.
#[derive(Debug, Default)]
pub struct Cipher {
    configs: HashMap<(usize, usize), Config>,
}

impl Cipher {
    /// Validate and register configurations, rejecting duplicate selection keys.
    ///
    /// Configurations are selected by `(output_length, number of chunks)`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidConfig`] if any configuration is invalid, or
    /// [`Error::DuplicateConfig`] if two configurations have the same selection
    /// key.
    pub fn new(configs: Vec<Config>) -> Result<Self, Error> {
        let mut cipher = Self::default();
        for config in configs {
            cipher.add_config(config)?;
        }
        Ok(cipher)
    }

    /// Validate and register one configuration.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidConfig`] if the configuration is invalid, or
    /// [`Error::DuplicateConfig`] if its selection key is already registered.
    pub fn add_config(&mut self, config: Config) -> Result<(), Error> {
        config.validate()?;
        let key = (config.output_length, config.chunk_bits.len());
        if self.configs.contains_key(&key) {
            return Err(Error::DuplicateConfig {
                output_length: key.0,
                num_chunks: key.1,
            });
        }
        self.configs.insert(key, config);
        Ok(())
    }

    fn config(&self, output_length: usize, num_chunks: usize) -> Result<&Config, Error> {
        self.configs
            .get(&(output_length, num_chunks))
            .ok_or(Error::MissingConfig {
                output_length,
                num_chunks,
            })
    }

    /// Encode chunks as Unicode code points.
    ///
    /// Selects the configuration by `encoding_length` and `chunks.len()`. For
    /// every chunk at or above a capacity threshold, `report` receives a
    /// [`CapacityEvent`]. Events are reported in chunk order before values are
    /// checked against their configured widths. An event with
    /// [`Severity::Error`] is only a diagnostic; encoding can still succeed if
    /// the values fit their widths.
    ///
    /// # Arguments
    ///
    /// * `chunks` - Integer values in most-significant-first order.
    /// * `encoding_length` - Number of output code points; also part of the
    ///   configuration selection key.
    /// * `report` - Callback for threshold reports. It is not called when no
    ///   threshold is reached or when no matching configuration exists.
    ///
    /// # Errors
    ///
    /// Returns [`Error::MissingConfig`] if no configuration matches, or
    /// [`Error::ChunkOutOfRange`] if a value does not fit its configured width.
    pub fn encode<F: FnMut(CapacityEvent)>(
        &self,
        chunks: &[BigUint],
        encoding_length: usize,
        mut report: F,
    ) -> Result<Vec<u32>, Error> {
        let config = self.config(encoding_length, chunks.len())?;
        for (index, (value, &width)) in chunks.iter().zip(&config.chunk_bits).enumerate() {
            let utilization = utilization(value, width);
            let (severity, threshold) = if meets_threshold(value, width, config.chunk_error_ratio) {
                (Severity::Error, config.chunk_error_ratio)
            } else if meets_threshold(value, width, config.chunk_warn_ratio) {
                (Severity::Warning, config.chunk_warn_ratio)
            } else {
                continue;
            };
            report(CapacityEvent {
                index,
                value: value.clone(),
                width,
                utilization,
                threshold,
                description: config.description.clone(),
                severity,
            });
        }
        let mut packed = BigUint::zero();
        for (index, (value, &width)) in chunks.iter().zip(&config.chunk_bits).enumerate() {
            if value.bits() > width as u64 {
                return Err(Error::ChunkOutOfRange { index, width });
            }
            packed = (packed << width) | value;
        }
        let half = config.chunk_bits.iter().sum::<usize>() / 2;
        let mask = (BigUint::one() << half) - BigUint::one();
        let mut left = (&packed >> half) & &mask;
        let mut right = &packed & &mask;
        for round in 0..config.rounds {
            let next = &left ^ round_function(config, &right, half, round, &mask);
            left = right;
            right = next;
        }
        let mut value = (left << half) | right;
        let base = BigUint::from(config.alphabet.len());
        let mut output = vec![config.alphabet[0]; config.output_length];
        for digit in output.iter_mut().rev() {
            let remainder = (&value % &base)
                .to_usize()
                .expect("remainder fits alphabet index");
            *digit = config.alphabet[remainder];
            value /= &base;
        }
        Ok(output)
    }

    /// Decode Unicode code points into integer chunks.
    ///
    /// Selects a configuration by `encoded.len()` and `num_chunks`. Noncanonical
    /// strings whose numeric value exceeds the block domain are accepted and
    /// reduced modulo the block size; re-encoding may therefore produce a
    /// different string.
    ///
    /// # Arguments
    ///
    /// * `encoded` - Identifier code points to decode.
    /// * `num_chunks` - Number of integer chunks to return.
    ///
    /// # Errors
    ///
    /// Returns [`Error::MissingConfig`] if no configuration matches, or
    /// [`Error::InvalidCharacter`] if a code point is not in the selected
    /// alphabet.
    pub fn decode(&self, encoded: &[u32], num_chunks: usize) -> Result<Vec<BigUint>, Error> {
        let config = self.config(encoded.len(), num_chunks)?;
        let digits: HashMap<u32, usize> = config
            .alphabet
            .iter()
            .copied()
            .enumerate()
            .map(|(i, c)| (c, i))
            .collect();
        let base = BigUint::from(config.alphabet.len());
        let mut value = BigUint::zero();
        for (index, &code_point) in encoded.iter().enumerate() {
            let digit = digits
                .get(&code_point)
                .ok_or(Error::InvalidCharacter { index, code_point })?;
            value = value * &base + BigUint::from(*digit);
        }
        let half = config.chunk_bits.iter().sum::<usize>() / 2;
        let mask = (BigUint::one() << half) - BigUint::one();
        let mut left = (&value >> half) & &mask;
        let mut right = &value & &mask;
        for round in (0..config.rounds).rev() {
            let previous = &right ^ round_function(config, &left, half, round, &mask);
            right = left;
            left = previous;
        }
        let mut packed = (left << half) | right;
        let mut chunks = Vec::with_capacity(num_chunks);
        for &width in config.chunk_bits.iter().rev() {
            let chunk_mask = (BigUint::one() << width) - BigUint::one();
            chunks.push(&packed & chunk_mask);
            packed >>= width;
        }
        chunks.reverse();
        Ok(chunks)
    }
}

fn utilization(value: &BigUint, width: usize) -> f64 {
    if value.is_zero() {
        return 0.0;
    }
    let shift = value.bits().saturating_sub(53);
    let leading = (value >> shift as usize).to_f64().expect("53 bits fit f64");
    let exponent = i128::from(shift) - width as i128;
    if exponent > 1023 {
        return f64::INFINITY;
    }
    if exponent < -1075 {
        return 0.0;
    }
    leading * 2f64.powi(exponent as i32)
}

fn meets_threshold(value: &BigUint, width: usize, threshold: f64) -> bool {
    let bits = threshold.to_bits();
    let exponent_bits = ((bits >> 52) & 0x7ff) as i32;
    let fraction = bits & ((1u64 << 52) - 1);
    let (mantissa, exponent) = if exponent_bits == 0 {
        (fraction, -1074)
    } else {
        (fraction | (1u64 << 52), exponent_bits - 1023 - 52)
    };
    let shift = width as i128 + i128::from(exponent);
    if shift >= 0 {
        value >= &(BigUint::from(mantissa) << shift as usize)
    } else {
        (value << (-shift) as usize) >= BigUint::from(mantissa)
    }
}

fn round_function(
    config: &Config,
    right: &BigUint,
    half: usize,
    round: u8,
    mask: &BigUint,
) -> BigUint {
    let byte_width = half.div_ceil(8);
    let bytes = right.to_bytes_be();
    let mut mac =
        Hmac::<Sha256>::new_from_slice(&config.secret_key).expect("HMAC accepts any key length");
    for _ in bytes.len()..byte_width {
        mac.update(&[0]);
    }
    mac.update(&bytes);
    mac.update(&[round]);
    let digest = mac.finalize().into_bytes();
    BigUint::from_bytes_be(&digest[..byte_width.min(digest.len())]) & mask
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(widths: &[usize], length: usize, key: &[u8]) -> Config {
        Config {
            chunk_bits: widths.to_vec(),
            alphabet: "123456789ABCDEFGHJKLMNPQRSTUVWXYZ"
                .chars()
                .map(u32::from)
                .collect(),
            output_length: length,
            secret_key: key.to_vec(),
            rounds: 4,
            description: "test".into(),
            chunk_warn_ratio: 1.0,
            chunk_error_ratio: 1.0,
        }
    }

    fn points(text: &str) -> Vec<u32> {
        text.chars().map(u32::from).collect()
    }
    fn values(values: &[u32]) -> Vec<BigUint> {
        values.iter().copied().map(BigUint::from).collect()
    }

    #[test]
    fn compatibility_vectors_and_noncanonical() {
        let old = config(
            &[24],
            5,
            b"This key is a sentence that does not need to be secret.",
        );
        let new = config(
            &[11, 19],
            6,
            b"This key is a sentence for static that does not need to be secret.",
        );
        let cipher = Cipher::new(vec![old, new]).unwrap();
        for (input, text) in [
            (&[0][..], "6SERU"),
            (&[1], "72KTL"),
            (&[123456], "AQ1FD"),
            (&[16777215], "1EJVJ"),
            (&[0, 0], "3CPFQR"),
            (&[1, 1], "M1KVX8"),
            (&[42, 12345], "MWS8HC"),
            (&[2047, 524287], "JHC79T"),
        ] {
            let chunks = values(input);
            assert_eq!(
                cipher.encode(&chunks, text.len(), |_| {}).unwrap(),
                points(text)
            );
            assert_eq!(cipher.decode(&points(text), input.len()).unwrap(), chunks);
        }
        for (text, expected) in [
            ("ZZZZZ", values(&[9289569])),
            ("ZZZZZZ", values(&[1203, 93017])),
        ] {
            let decoded = cipher.decode(&points(text), expected.len()).unwrap();
            assert_eq!(decoded, expected);
            assert_ne!(
                cipher.encode(&decoded, text.len(), |_| {}).unwrap(),
                points(text)
            );
        }
    }

    #[test]
    fn validation_and_capacity_events() {
        let mut settings = config(&[4, 4], 4, b"");
        settings.chunk_warn_ratio = 0.5;
        settings.chunk_error_ratio = 0.75;
        let mut cipher = Cipher::new(vec![settings.clone()]).unwrap();
        assert!(matches!(
            cipher.add_config(settings.clone()),
            Err(Error::DuplicateConfig { .. })
        ));
        let mut events = Vec::new();
        assert!(matches!(
            cipher.encode(&values(&[8, 16]), 4, |e| events.push(e)),
            Err(Error::ChunkOutOfRange { index: 1, .. })
        ));
        assert_eq!(
            events.iter().map(|e| e.severity).collect::<Vec<_>>(),
            vec![Severity::Warning, Severity::Error]
        );
        assert_eq!(
            (
                events[0].index,
                events[0].width,
                events[0].utilization,
                events[0].threshold
            ),
            (0, 4, 0.5, 0.5)
        );
        assert_eq!(events[1].value, BigUint::from(16u8));
        assert_eq!(events[1].description, "test");
        assert!(matches!(
            cipher.decode(&points("111!"), 2),
            Err(Error::InvalidCharacter { index: 3, .. })
        ));
        assert!(matches!(
            cipher.decode(&points("1111"), 1),
            Err(Error::MissingConfig { .. })
        ));
        for mutation in 0..8 {
            let mut bad = settings.clone();
            match mutation {
                0 => bad.chunk_bits.clear(),
                1 => bad.chunk_bits = vec![3],
                2 => bad.chunk_bits = vec![0],
                3 => bad.alphabet = vec![1, 1],
                4 => bad.output_length = 3,
                5 => bad.rounds = 3,
                6 => bad.chunk_warn_ratio = f64::NAN,
                _ => {
                    bad.chunk_bits = vec![100];
                    bad.output_length = 4;
                }
            }
            assert!(matches!(
                Cipher::new(vec![bad]),
                Err(Error::InvalidConfig(_))
            ));
        }
        assert!(!format!("{settings:?}").contains("secret_key: []"));
    }

    #[test]
    fn exhaustive_small_domain_and_unicode() {
        let mut settings = config(&[0, 3, 3], 4, b"key");
        settings.alphabet = vec![0xd800, 0x1f600, 65];
        let cipher = Cipher::new(vec![settings]).unwrap();
        let mut seen = HashSet::new();
        for i in 0..8 {
            for j in 0..8 {
                let input = values(&[0, i, j]);
                let output = cipher.encode(&input, 4, |_| {}).unwrap();
                assert!(seen.insert(output.clone()));
                assert_eq!(cipher.decode(&output, 3).unwrap(), input);
                assert_eq!(cipher.encode(&input, 4, |_| {}).unwrap(), output);
            }
        }
        assert!(matches!(
            cipher.encode(&values(&[1, 0, 0]), 4, |_| {}),
            Err(Error::ChunkOutOfRange { index: 0, .. })
        ));
    }

    #[test]
    fn wide_halves_and_default_threshold() {
        let settings = config(&[0, 520], 104, b"wide");
        let cipher = Cipher::new(vec![settings]).unwrap();
        let input = vec![
            BigUint::zero(),
            (BigUint::one() << 520usize) - BigUint::one(),
        ];
        let mut events = Vec::new();
        let encoded = cipher.encode(&input, 104, |e| events.push(e)).unwrap();
        assert!(events.is_empty());
        assert_eq!(cipher.decode(&encoded, 2).unwrap(), input);
    }

    #[test]
    fn impossible_huge_width_does_not_allocate_the_width_sized_target() {
        let settings = config(&[1usize << 60], 4, b"key");
        assert!(matches!(
            Cipher::new(vec![settings]),
            Err(Error::InvalidConfig("alphabet has insufficient capacity"))
        ));
    }
}
