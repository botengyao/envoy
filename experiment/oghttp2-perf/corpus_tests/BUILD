load("@rules_cc//cc:defs.bzl", "cc_test")
load("//bazel:envoy_build_system.bzl", "envoy_package")

licenses(["notice"])  # Apache 2

envoy_package()

# Replays the corpora of the fuzz tests that the changes affect. Fuzz tests are empty on macOS.
FUZZ_TESTS = {
    "//test/common/buffer": ["buffer_fuzz_test"],
    "//test/common/http": [
        "http1_codec_impl_fuzz_test",
        "http2_codec_impl_fuzz_test",
        "conn_manager_impl_fuzz_test",
        "header_map_impl_fuzz_test",
    ],
    "//test/common/http/http2": [
        "hpack_fuzz_test",
        "http2_connection_fuzz_test",
        "request_header_fuzz_test",
        "response_header_fuzz_test",
    ],
}

[
    cc_test(
        name = name.replace("_fuzz_test", "_corpus_test"),
        size = "large",
        args = ["$(locations %s:%s_corpus_files)" % (package, name)],
        data = ["%s:%s_corpus_files" % (package, name)],
        linkstatic = True,
        deps = [
            "%s:%s_lib" % (package, name),
            "//test/fuzz:main",
        ],
    )
    for package, names in FUZZ_TESTS.items()
    for name in names
]
