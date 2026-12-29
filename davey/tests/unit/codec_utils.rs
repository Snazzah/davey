//! Ported from libdave
//! [`cpp/test/codec_utils_tests.cpp`](https://github.com/discord/libdave/blob/8de72b1f8a2ac3c5a5270755bb8091a62e3c6169/cpp/test/codec_utils_tests.cpp)

use crate::cryptor::{
  Codec,
  codec_utils::{process_frame_h264, process_frame_h265, process_frame_vp8},
  frame_processors::{InboundFrameProcessor, OutboundFrameProcessor, Range},
};

use super::common::{RANDOM_BYTES, from_hex};

fn process(hex: &str, codec: Codec) -> OutboundFrameProcessor {
  let frame = from_hex(hex);
  let mut frame_processor = OutboundFrameProcessor::new();
  frame_processor.process_frame(&frame, codec);
  frame_processor
}

fn ranges(frame_processor: &OutboundFrameProcessor) -> Vec<(usize, usize)> {
  frame_processor
    .unencrypted_ranges
    .iter()
    .map(|&Range { offset, size }| (offset, size))
    .collect()
}

/// libdave: [`CodecUtilsTests.RandomOpusFrame`](https://github.com/discord/libdave/blob/8de72b1f8a2ac3c5a5270755bb8091a62e3c6169/cpp/test/codec_utils_tests.cpp#L21)
#[test]
fn random_opus_frame() {
  let incoming_frame = from_hex(RANDOM_BYTES);

  let mut frame_processor = OutboundFrameProcessor::new();
  frame_processor.process_frame(&incoming_frame, Codec::OPUS);

  assert_eq!(incoming_frame.len(), 76);
  assert_eq!(frame_processor.unencrypted_bytes.len(), 0);
  assert_eq!(frame_processor.encrypted_bytes.len(), incoming_frame.len());
  assert_eq!(frame_processor.unencrypted_ranges.len(), 0);
}

/// libdave: [`CodecUtilsTests.SplitReconstruct`](https://github.com/discord/libdave/blob/8de72b1f8a2ac3c5a5270755bb8091a62e3c6169/cpp/test/codec_utils_tests.cpp#L46)
#[test]
fn split_reconstruct() {
  let incoming_frame = from_hex(&format!(
    "{RANDOM_BYTES} 0000000000000000 00 000a 140a 280a 3c0a 14 fafa"
  ));
  let mut reconstructed_frame = vec![0u8; incoming_frame.len()];

  let mut frame_processor = InboundFrameProcessor::new();
  frame_processor.parse_frame(&incoming_frame);
  frame_processor
    .plaintext
    .copy_from_slice(&frame_processor.ciphertext);
  let bytes_written = frame_processor.reconstruct_frame(&mut reconstructed_frame);

  assert_eq!(bytes_written, 76);
  assert_eq!(
    incoming_frame[..bytes_written],
    reconstructed_frame[..bytes_written]
  );
}

/// libdave: [`CodecUtilsTests.H264SliceOneByteExpGolomb`](https://github.com/discord/libdave/blob/8de72b1f8a2ac3c5a5270755bb8091a62e3c6169/cpp/test/codec_utils_tests.cpp#L73)
#[test]
fn h264_slice_one_byte_exp_golomb() {
  // start code, nal unit header
  // 3 exponential golomb values (first_mb_in_slice, slice_type, pic_parameter_set_id)
  // then slice payloads
  let frame_processor = process("0000000161e0fafafa", Codec::H264);
  assert_eq!(ranges(&frame_processor), [(0, 6)]);
}

/// libdave: [`CodecUtilsTests.H264ShortIDROneByteExpGolomb`](https://github.com/discord/libdave/blob/8de72b1f8a2ac3c5a5270755bb8091a62e3c6169/cpp/test/codec_utils_tests.cpp#L96)
#[test]
fn h264_short_idr_one_byte_exp_golomb() {
  // SPS NAL UNIT, PPS NAL UNIT, then IDR NAL Unit
  // for IDR: nal unit header, then 3 exponential golomb values (first_mb_in_slice, slice_type,
  // pic_parameter_set_id) then IDR payloads
  let frame_processor = process(
    "000000016742c00d8c8d40d0fbc900f08846a00000000168ce3c800000000165b8fafafa",
    Codec::H264,
  );
  assert_eq!(ranges(&frame_processor), [(0, 33)]);
}

/// libdave: [`CodecUtilsTests.H264ShortIDRTwoByteExpGolomb`](https://github.com/discord/libdave/blob/8de72b1f8a2ac3c5a5270755bb8091a62e3c6169/cpp/test/codec_utils_tests.cpp#L119)
#[test]
fn h264_short_idr_two_byte_exp_golomb() {
  // SPS NAL UNIT, PPS NAL UNIT, then IDR NAL Unit
  // for IDR: nal unit header, then 3 exponential golomb values (first_mb_in_slice, slice_type,
  // pic_parameter_set_id) then IDR payloads
  let frame_processor = process(
    "000000016742c00d8c8d40d0fbc900f08846a00000000168ce3c8000000001654760fafafa",
    Codec::H264,
  );
  assert_eq!(ranges(&frame_processor), [(0, 34)]);
}

/// libdave: [`CodecUtilsTests.H264LongIDROneByteExpGolomb`](https://github.com/discord/libdave/blob/8de72b1f8a2ac3c5a5270755bb8091a62e3c6169/cpp/test/codec_utils_tests.cpp#L142)
#[test]
fn h264_long_idr_one_byte_exp_golomb() {
  // SPS NAL UNIT, PPS NAL UNIT, SEI NAL unit, then IDR NAL Unit
  // which has nal unit header,
  // then 3 exponential golomb values (first_mb_in_slice, slice_type, pic_parameter_set_id)
  // then IDR payloads
  let frame_processor = process(
    "00000001274d0033ab402802dd00da08846a000000000128ee3c800000000106051a47564adc5c4c433f94efc511\
     3cd143a801ffccccff020004ca90800000000125b8fafafa",
    Codec::H264,
  );
  assert_eq!(ranges(&frame_processor), [(0, 67)]);
}

/// libdave: [`CodecUtilsTests.H264LongIDRTwoByteExpGolomb`](https://github.com/discord/libdave/blob/8de72b1f8a2ac3c5a5270755bb8091a62e3c6169/cpp/test/codec_utils_tests.cpp#L167)
#[test]
fn h264_long_idr_two_byte_exp_golomb() {
  // SPS NAL UNIT, PPS NAL UNIT, SEI NAL unit, then IDR NAL Unit
  // which has nal unit header, then 3 exponential golomb values
  // (first_mb_in_slice, slice_type, pic_parameter_set_id) then IDR payloads
  let frame_processor = process(
    "00000001274d0033ab402802dd00da08846a000000000128ee3c800000000106051a47564adc5c4c433f94efc5\
     11\
     3cd143a801ffccccff020004ca908000000001254760fafafa",
    Codec::H264,
  );
  assert_eq!(ranges(&frame_processor), [(0, 68)]);
}

/// libdave: [`CodecUtilsTests.H264EmulationPreventionInEarlyExpGolomb`](https://github.com/discord/libdave/blob/8de72b1f8a2ac3c5a5270755bb8091a62e3c6169/cpp/test/codec_utils_tests.cpp#L192)
#[test]
fn h264_emulation_prevention_in_early_exp_golomb() {
  let frame_processor = process("00000001610000038000e0fafafa", Codec::H264);
  assert_eq!(ranges(&frame_processor), [(0, 11)]);
}

/// libdave: [`CodecUtilsTests.H264ThreeByteShortCodeExtension`](https://github.com/discord/libdave/blob/8de72b1f8a2ac3c5a5270755bb8091a62e3c6169/cpp/test/codec_utils_tests.cpp#L212)
#[test]
fn h264_three_byte_short_code_extension() {
  let incoming_frame = from_hex(
    "000000012764001fac2b602802dd8088000003000800000301b46d0e1970\
     00000128ee3cb0000001258880ababab",
  );
  let mut encrypted_frame = vec![0u8; incoming_frame.len() * 2];

  let mut frame_processor = OutboundFrameProcessor::new();
  frame_processor.process_frame(&incoming_frame, Codec::H264);

  assert_eq!(ranges(&frame_processor), [(0, 45)]);

  let bytes_to_encrypt = &frame_processor.encrypted_bytes;
  let encrypted_bytes = &frame_processor.ciphertext_bytes;
  assert_eq!(bytes_to_encrypt.len(), encrypted_bytes.len());
  encrypted_frame[..bytes_to_encrypt.len()].copy_from_slice(bytes_to_encrypt);

  let reconstructed_size = bytes_to_encrypt.len() + frame_processor.unencrypted_bytes.len();
  frame_processor
    .reconstruct_frame(&mut encrypted_frame[..reconstructed_size])
    .expect("frame should be large enough");

  let expected_unencrypted_header = from_hex(
    "000000012764001fac2b602802dd8088000003000800000301b46d0e19700000000128ee3cb000000001258880",
  );
  assert_eq!(
    encrypted_frame[..expected_unencrypted_header.len()],
    expected_unencrypted_header
  );
}

/// libdave: [`CodecUtilsTests.H264TwoSliceTest`](https://github.com/discord/libdave/blob/8de72b1f8a2ac3c5a5270755bb8091a62e3c6169/cpp/test/codec_utils_tests.cpp#L250)
#[test]
fn h264_two_slice() {
  // start code, nal unit header
  // 3 exponential golomb values (first_mb_in_slice, slice_type, pic_parameter_set_id)
  // then slice payload
  // and repeated again
  let frame_processor = process("0000000161e0fafafa0000000161e0fafafa", Codec::H264);
  assert_eq!(ranges(&frame_processor), [(0, 6), (9, 6)]);
}

/// libdave: [`CodecUtilsTests.H265IdrSlice`](https://github.com/discord/libdave/blob/8de72b1f8a2ac3c5a5270755bb8091a62e3c6169/cpp/test/codec_utils_tests.cpp#L276)
#[test]
fn h265_idr_slice() {
  let frame_processor = process(
    "0000000140010c01ffff016000000300b0000003000003005d17024\
     000000001420101016000000300b0000003000003005da00280802d16205ee45914bff2e7f13fa2\
     000000014401c072f05324000000014e01051a47564adc5c4c433f94efc5113cd143a803ee0000ee02001fc8b88\
     0000000012801abab",
    Codec::H265,
  );
  assert_eq!(ranges(&frame_processor), [(0, 119)]);
}

/// libdave: [`CodecUtilsTests.H265TsaSlice`](https://github.com/discord/libdave/blob/8de72b1f8a2ac3c5a5270755bb8091a62e3c6169/cpp/test/codec_utils_tests.cpp#L299)
#[test]
fn h265_tsa_slice() {
  let frame_processor = process("000000010201abab", Codec::H265);
  assert_eq!(ranges(&frame_processor), [(0, 6)]);
}

/// libdave: [`CodecUtilsTests.H265SimpleThreeByteCodeExtension`](https://github.com/discord/libdave/blob/8de72b1f8a2ac3c5a5270755bb8091a62e3c6169/cpp/test/codec_utils_tests.cpp#L318)
#[test]
fn h265_simple_three_byte_code_extension() {
  let frame_processor = process("0000010201abab", Codec::H265);
  assert_eq!(ranges(&frame_processor), [(0, 6)]);
}

/// libdave: [`CodecUtilsTests.H265MultipleThreeByteCodeExtensions`](https://github.com/discord/libdave/blob/8de72b1f8a2ac3c5a5270755bb8091a62e3c6169/cpp/test/codec_utils_tests.cpp#L337)
#[test]
fn h265_multiple_three_byte_code_extensions() {
  let frame_processor = process(
    "00000140010c01ffff016000000300b0000003000003005d17024\
     0000001420101016000000300b0000003000003005da00280802d16205ee45914bff2e7f13fa2\
     000000014401c072f05324000000014e01051a47564adc5c4c433f94efc5113cd143a803ee0000ee02001fc8b88\
     00000012801abab",
    Codec::H265,
  );
  assert_eq!(ranges(&frame_processor), [(0, 119)]);
}

/// libdave: [`CodecUtilsTests.H265TwoIdrSlice`](https://github.com/discord/libdave/blob/8de72b1f8a2ac3c5a5270755bb8091a62e3c6169/cpp/test/codec_utils_tests.cpp#L360)
#[test]
fn h265_two_idr_slice() {
  let frame_processor = process("0000010201abab0000010201abab", Codec::H265);
  assert_eq!(ranges(&frame_processor), [(0, 6), (8, 6)]);
}

// The tests below are ported from libdave b5463c4, which hardened the H26X frame parser.
// libdave asserts on malformed encoder output in debug builds and returns false in release builds.
// Only the release behavior is ported: a malformed frame is refused and encrypted as a whole.

type ProcessFrameFn = fn(&mut OutboundFrameProcessor, &[u8]) -> bool;

/// libdave: `ExpectRejectsFrames` in
/// [`cpp/test/codec_utils_tests.cpp`](https://github.com/discord/libdave/blob/b5463c443df74db75a713c775b09a847621e6d62/cpp/test/codec_utils_tests.cpp#L30-L44)
fn expect_rejects_frames(process_frame: ProcessFrameFn, frames: &[(&str, &str)]) {
  let accepted: Vec<String> = frames
    .iter()
    .filter(|(hex, _)| process_frame(&mut OutboundFrameProcessor::new(), &from_hex(hex)))
    .map(|(hex, reason)| format!("frame {hex:?} ({reason})"))
    .collect();
  assert!(
    accepted.is_empty(),
    "malformed frames were not rejected:\n  {}",
    accepted.join("\n  ")
  );
}

/// libdave: `ExpectProcessesFrame` in
/// [`cpp/test/codec_utils_tests.cpp`](https://github.com/discord/libdave/blob/b5463c443df74db75a713c775b09a847621e6d62/cpp/test/codec_utils_tests.cpp#L46-L60)
fn expect_processes_frame(
  process_frame: ProcessFrameFn,
  hex: &str,
  unencrypted_header_size: usize,
  expected_encrypted_hex: &str,
) {
  let frame = from_hex(hex);
  let mut frame_processor = OutboundFrameProcessor::new();
  assert!(process_frame(&mut frame_processor, &frame));
  assert_eq!(ranges(&frame_processor), [(0, unencrypted_header_size)]);
  assert_eq!(
    frame_processor.encrypted_bytes,
    from_hex(expected_encrypted_hex)
  );
}

/// `expected_frame_hex` is the frame rebuilt from its unencrypted and encrypted bytes, which has
/// every start code rewritten as a 4 byte start code.
///
/// libdave: `ExpectPassesThroughFrame` in
/// [`cpp/test/codec_utils_tests.cpp`](https://github.com/discord/libdave/blob/b5463c443df74db75a713c775b09a847621e6d62/cpp/test/codec_utils_tests.cpp#L62-L81)
fn expect_passes_through_frame(
  codec: Codec,
  hex: &str,
  expected_frame_hex: &str,
  expected_encrypted_hex: &str,
) {
  let mut frame_processor = process(hex, codec);
  assert_eq!(
    frame_processor.encrypted_bytes,
    from_hex(expected_encrypted_hex),
    "frame: {hex}"
  );

  frame_processor.ciphertext_bytes = frame_processor.encrypted_bytes.clone();
  let mut reconstructed =
    vec![0u8; frame_processor.unencrypted_bytes.len() + frame_processor.encrypted_bytes.len()];
  let size = frame_processor
    .reconstruct_frame(&mut reconstructed)
    .unwrap();
  reconstructed.truncate(size);
  assert_eq!(reconstructed, from_hex(expected_frame_hex), "frame: {hex}");
}

/// libdave: [`CodecUtilsTests.Vp8RejectsShortFrames`](https://github.com/discord/libdave/blob/b5463c443df74db75a713c775b09a847621e6d62/cpp/test/codec_utils_tests.cpp#L445)
#[test]
fn vp8_rejects_short_frames() {
  expect_rejects_frames(
    process_frame_vp8,
    &[
      ("", "VP8 frame is empty"),
      // key frames need a 10 byte payload header
      ("00", "too small to contain its payload header"),
      ("0000000000", "too small to contain its payload header"),
    ],
  );
}

/// libdave: [`CodecUtilsTests.Vp8ProcessesWellFormedFrames`](https://github.com/discord/libdave/blob/b5463c443df74db75a713c775b09a847621e6d62/cpp/test/codec_utils_tests.cpp#L456)
#[test]
fn vp8_processes_well_formed_frames() {
  expect_processes_frame(process_frame_vp8, "50010203040506070809aabb", 10, "aabb");
  expect_processes_frame(process_frame_vp8, "51aabbcc", 1, "aabbcc");
}

/// libdave: [`CodecUtilsTests.H264RejectsShortAndMalformedFrames`](https://github.com/discord/libdave/blob/b5463c443df74db75a713c775b09a847621e6d62/cpp/test/codec_utils_tests.cpp#L462)
#[test]
fn h264_rejects_short_and_malformed_frames() {
  expect_rejects_frames(
    process_frame_h264,
    &[
      ("", "too small to contain a NAL unit"),
      ("00", "too small to contain a NAL unit"),
      ("0000", "too small to contain a NAL unit"),
      // start code with no NAL unit header
      ("00000001", "does not contain a NAL unit"),
      // slice whose PPS ID runs past the end of the NAL unit
      ("000000016100", "PPS ID overflows NAL unit"),
      // PPS ID exp-golomb code is cut off by the next start code
      ("0000000161680000000165b8", "PPS ID overflows NAL unit"),
      ("000001050000000101", "PPS ID overflows NAL unit"),
      // IDR NAL unit that is only its header byte
      ("0000010500000101", "PPS ID overflows NAL unit"),
      // PPS ID runs past the end of the frame
      ("0000010510", "PPS ID overflows NAL unit"),
      (
        "0000016100000000",
        "Unexpectedly large exponential golomb encoded value",
      ),
      (
        "ab0000000161e0fafa",
        "does not start with an Annex B start code",
      ),
      // length prefixed NAL units, the second length (261) reads as a start code
      (
        "0000000309f0aa0000010561e0fafa",
        "does not start with an Annex B start code",
      ),
      // back to back start codes give a zero length non-VCL NAL unit
      (
        "0000000109f000000100000161e0fafa",
        "NAL unit header is truncated",
      ),
    ],
  );
}

/// libdave: [`CodecUtilsTests.H264ProcessesWellFormedFrame`](https://github.com/discord/libdave/blob/b5463c443df74db75a713c775b09a847621e6d62/cpp/test/codec_utils_tests.cpp#L490)
#[test]
fn h264_processes_well_formed_frame() {
  expect_processes_frame(process_frame_h264, "0000000161e0fafafa", 6, "fafafa");
}

/// libdave: [`CodecUtilsTests.H264AcceptsLeadingZeroBytes`](https://github.com/discord/libdave/blob/b5463c443df74db75a713c775b09a847621e6d62/cpp/test/codec_utils_tests.cpp#L495)
#[test]
fn h264_accepts_leading_zero_bytes() {
  expect_processes_frame(process_frame_h264, "00000000000161e0fafa", 6, "fafa");
}

/// libdave: [`CodecUtilsTests.H264KeepsTrailingOneByteNalUnit`](https://github.com/discord/libdave/blob/b5463c443df74db75a713c775b09a847621e6d62/cpp/test/codec_utils_tests.cpp#L500)
#[test]
fn h264_keeps_trailing_one_byte_nal_unit() {
  // end of sequence NAL units are only their header byte
  let frame = from_hex("0000000161e0fafa0000010a");
  let mut frame_processor = OutboundFrameProcessor::new();
  assert!(process_frame_h264(&mut frame_processor, &frame));
  assert_eq!(
    frame_processor.unencrypted_bytes,
    from_hex("0000000161e0000000010a")
  );
  assert_eq!(frame_processor.encrypted_bytes, from_hex("fafa"));
}

/// libdave: [`CodecUtilsTests.H265RejectsShortAndMalformedFrames`](https://github.com/discord/libdave/blob/b5463c443df74db75a713c775b09a847621e6d62/cpp/test/codec_utils_tests.cpp#L511)
#[test]
fn h265_rejects_short_and_malformed_frames() {
  expect_rejects_frames(
    process_frame_h265,
    &[
      ("", "too small to contain a NAL unit"),
      ("00", "too small to contain a NAL unit"),
      ("0000", "too small to contain a NAL unit"),
      // start code followed by one byte of the two byte NAL unit header
      ("0000000140", "NAL unit header is truncated"),
      ("000000010201abab00000102", "NAL unit header is truncated"),
      // VCL NAL unit cut to one byte by the next start code
      ("00000001020000014001abab", "NAL unit header is truncated"),
      ("0000010200000140", "NAL unit header is truncated"),
      (
        "ab000000010201abab",
        "does not start with an Annex B start code",
      ),
      // length prefixed NAL units, the second length (261) reads as a start code
      (
        "00000003460150000001050201abab",
        "does not start with an Annex B start code",
      ),
      // back to back start codes give a zero length NAL unit
      (
        "000000014601500000010000010201abab",
        "NAL unit header is truncated",
      ),
      // non-VCL NAL unit cut to one byte by the next start code
      (
        "0000000140010c01000001400000010201abab",
        "NAL unit header is truncated",
      ),
    ],
  );
}

/// libdave: [`CodecUtilsTests.H265ProcessesWellFormedFrame`](https://github.com/discord/libdave/blob/b5463c443df74db75a713c775b09a847621e6d62/cpp/test/codec_utils_tests.cpp#L535)
#[test]
fn h265_processes_well_formed_frame() {
  expect_processes_frame(process_frame_h265, "000000010201abab", 6, "abab");
}

/// libdave: [`CodecUtilsTests.H265AcceptsLeadingZeroBytes`](https://github.com/discord/libdave/blob/b5463c443df74db75a713c775b09a847621e6d62/cpp/test/codec_utils_tests.cpp#L540)
#[test]
fn h265_accepts_leading_zero_bytes() {
  expect_processes_frame(process_frame_h265, "0000000000010201abab", 6, "abab");
}

/// libdave: [`CodecUtilsTests.H264PassesThroughEncoderFrameLayouts`](https://github.com/discord/libdave/blob/b5463c443df74db75a713c775b09a847621e6d62/cpp/test/codec_utils_tests.cpp#L545)
#[test]
fn h264_passes_through_encoder_frame_layouts() {
  // access unit delimiter and SEI ahead of an IDR slice
  expect_passes_through_frame(
    Codec::H264,
    "0000000109f0 000000010605011a80 0000000165b8fafa",
    "0000000109f0000000010605011a800000000165b8fafa",
    "fafa",
  );
  // filler data after a slice, as emitted by CBR hardware encoders
  expect_passes_through_frame(
    Codec::H264,
    "0000000161e0fafa 000000010cffffff80",
    "0000000161e0fafa000000010cffffff80",
    "fafa",
  );
  // trailing zero bytes between NAL units and at the end of the frame
  expect_passes_through_frame(
    Codec::H264,
    "0000000161e0fafa00 0000000161e0abab0000",
    "0000000161e0fafa000000000161e0abab0000",
    "fafa00abab0000",
  );
  // three byte start codes
  expect_passes_through_frame(
    Codec::H264,
    "00000109f0 00000165b8fafa",
    "0000000109f00000000165b8fafa",
    "fafa",
  );
}

/// libdave: [`CodecUtilsTests.H265PassesThroughEncoderFrameLayouts`](https://github.com/discord/libdave/blob/b5463c443df74db75a713c775b09a847621e6d62/cpp/test/codec_utils_tests.cpp#L574)
#[test]
fn h265_passes_through_encoder_frame_layouts() {
  // access unit delimiter, prefix SEI, IDR slice and suffix SEI
  expect_passes_through_frame(
    Codec::H265,
    "00000001460150 000000014e0105011a80 000000012601afafaf 0000000150010401ab80",
    "00000001460150000000014e0105011a80000000012601afafaf0000000150010401ab80",
    "afafaf",
  );
  // filler data after a slice, as emitted by CBR hardware encoders
  expect_passes_through_frame(
    Codec::H265,
    "000000010201abab 000000014c01ffffff80",
    "000000010201abab000000014c01ffffff80",
    "abab",
  );
  // trailing zero bytes between NAL units and at the end of the frame
  expect_passes_through_frame(
    Codec::H265,
    "000000010201abab00 000000010201cdcd0000",
    "000000010201abab00000000010201cdcd0000",
    "abab00cdcd0000",
  );
  // nonzero temporal ID and three byte start codes
  expect_passes_through_frame(
    Codec::H265,
    "00000146035000000102030abc",
    "000000014603500000000102030abc",
    "0abc",
  );
}

/// libdave: [`CodecUtilsTests.MalformedFrameFallsBackToFullEncryption`](https://github.com/discord/libdave/blob/b5463c443df74db75a713c775b09a847621e6d62/cpp/test/codec_utils_tests.cpp#L602)
#[test]
fn malformed_frame_falls_back_to_full_encryption() {
  for (codec, hex, reason) in [
    (
      Codec::VP8,
      "00aabb",
      "too small to contain its payload header",
    ),
    (Codec::H264, "000000016100", "PPS ID overflows NAL unit"),
    (
      Codec::H265,
      "00000001020000014001abab",
      "NAL unit header is truncated",
    ),
  ] {
    let frame_processor = process(hex, codec);
    assert_eq!(
      ranges(&frame_processor),
      [],
      "{codec:?} frame {hex:?} ({reason})"
    );
    assert_eq!(
      frame_processor.encrypted_bytes,
      from_hex(hex),
      "{codec:?} frame {hex:?} ({reason})"
    );
  }
}

/// A frame of length prefixed NAL units is not an Annex B frame. libdave covers this with the
/// "length prefixed NAL units" frames of the two tests above. This frame is the case where it
/// matters most, as the second length (268) reads as a start code followed by a filler data NAL
/// unit, which is copied unencrypted.
#[test]
fn length_prefixed_frame_falls_back_to_full_encryption() {
  let mut frame = from_hex("00000002 09f0 0000010c 65b8");
  frame.resize(frame.len() + 0x10a, 0xab);

  for codec in [Codec::H264, Codec::H265] {
    let mut frame_processor = OutboundFrameProcessor::new();
    frame_processor.process_frame(&frame, codec);
    assert_eq!(ranges(&frame_processor), [], "codec: {codec:?}");
    assert_eq!(frame_processor.encrypted_bytes, frame, "codec: {codec:?}");
  }
}

/// Frames that are too small to hold their VP8 payload header are fully encrypted.
#[test]
fn vp8_truncated_header() {
  for hex in ["", "00", "100000", "100000112233445566"] {
    let frame_processor = process(hex, Codec::VP8);
    assert_eq!(ranges(&frame_processor), [], "frame: {hex:?}");
    assert_eq!(frame_processor.encrypted_bytes, from_hex(hex));
  }
}

#[test]
fn vp8_minimum_size_header() {
  let key_frame = process("10000011223344556677", Codec::VP8);
  assert_eq!(ranges(&key_frame), [(0, 10)]);

  let delta_frame = process("01", Codec::VP8);
  assert_eq!(ranges(&delta_frame), [(0, 1)]);
}

/// Frames with a start code inside of a NAL unit header are fully encrypted.
#[test]
fn h265_truncated_nal_unit_header() {
  for hex in [
    // no header, three and four byte start codes
    "000001000001020155",
    "00000100000001020155",
    // one byte header, VCL and non-VCL
    "00000102000001020155",
    "00000140000001020155",
    // after a valid NAL unit
    "0000010201ab00000102000001020155",
  ] {
    let frame_processor = process(hex, Codec::H265);
    assert_eq!(ranges(&frame_processor), [], "frame: {hex:?}");
    assert_eq!(frame_processor.encrypted_bytes, from_hex(hex));
  }
}
