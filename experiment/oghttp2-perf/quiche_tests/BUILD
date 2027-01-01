load("//bazel:envoy_build_system.bzl", "envoy_cc_test", "envoy_package")
load("//bazel/external:quiche.bzl", "quiche_copts")

licenses(["notice"])  # Apache 2

envoy_package()

# The HTTP/2 tests of QUICHE that the overlay of the Envoy registry does not build.
TESTS = {
    "core": [
        "array_output_buffer_test",
        "priority_write_scheduler_test",
        "spdy_frame_builder_test",
        "spdy_framer_test",
        "spdy_protocol_test",
    ],
    "decoder": [
        "decode_http2_structures_test",
        "http2_frame_decoder_test",
        "http2_structure_decoder_test",
    ],
    "hpack": [
        "hpack_decoder_adapter_test",
        "hpack_encoder_test",
        "hpack_entry_test",
        "hpack_header_table_test",
        "hpack_output_stream_test",
        "hpack_round_trip_test",
        "hpack_static_table_test",
        "hpack_string_ring_test",
    ],
    "hpack/decoder": [
        "hpack_block_collector_test",
        "hpack_block_decoder_test",
        "hpack_decoder_state_test",
        "hpack_decoder_string_buffer_test",
        "hpack_decoder_tables_test",
        "hpack_decoder_test",
        "hpack_entry_decoder_test",
        "hpack_entry_type_decoder_test",
        "hpack_string_decoder_test",
        "hpack_whole_entry_buffer_test",
    ],
    "hpack/huffman": [
        "hpack_huffman_decoder_test",
        "hpack_huffman_encoder_test",
        "hpack_huffman_transcoder_test",
    ],
}

[
    envoy_cc_test(
        name = test,
        srcs = ["@quiche//:quiche/http2/%s/%s.cc" % (directory, test)],
        copts = quiche_copts,
        tags = ["quiche"],
        deps = [
            "//test/common/quic/platform:quiche_expect_bug_impl_lib",
            "@quiche//:local_http2_test_tools",
        ],
    )
    for directory, tests in TESTS.items()
    for test in tests
]
