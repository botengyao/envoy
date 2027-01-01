load("//bazel:envoy_build_system.bzl", "envoy_cc_test_binary", "envoy_package")

licenses(["notice"])  # Apache 2

envoy_package()

envoy_cc_test_binary(
    name = "codec_lab",
    srcs = ["codec_lab.cc"],
    deps = [
        "//bazel/external:gperftools",
        "//source/common/api:api_lib",
        "//source/common/buffer:buffer_lib",
        "//source/common/common:random_generator_lib",
        "//source/common/event:libevent_lib",
        "//source/common/http:header_map_lib",
        "//source/common/http:utility_lib",
        "//source/common/http/http2:codec_lib",
        "//source/common/memory:stats_lib",
        "//source/common/runtime:runtime_features_lib",
        "//source/common/stats:isolated_store_lib",
        "//test/mocks/network:connection_mocks",
        "//test/mocks/server:overload_manager_mocks",
        "//test/test_common:simulated_time_system_lib",
        "//test/test_common:utility_lib",
        "@envoy_api//envoy/config/core/v3:pkg_cc_proto",
    ],
)

envoy_cc_test_binary(
    name = "codec_fuzz",
    srcs = ["codec_fuzz.cc"],
    deps = [
        "//source/common/api:api_lib",
        "//source/common/buffer:buffer_lib",
        "//source/common/buffer:watermark_buffer_lib",
        "//source/common/common:random_generator_lib",
        "//source/common/event:libevent_lib",
        "//source/common/http:header_map_lib",
        "//source/common/http:utility_lib",
        "//source/common/http/http2:codec_lib",
        "//source/common/runtime:runtime_features_lib",
        "//source/common/stats:isolated_store_lib",
        "//test/mocks/network:connection_mocks",
        "//test/mocks/server:overload_manager_mocks",
        "//test/test_common:simulated_time_system_lib",
        "//test/test_common:utility_lib",
        "@abseil-cpp//absl/strings",
        "@envoy_api//envoy/config/core/v3:pkg_cc_proto",
        "@envoy_api//envoy/config/overload/v3:pkg_cc_proto",
        "@quiche//:http2_core_headers_handler_interface_lib",
        "@quiche//:http2_hpack_hpack_decoder_adapter_lib",
    ],
)

envoy_cc_test_binary(
    name = "hpack_lab",
    srcs = ["hpack_lab.cc"],
    deps = [
        "@abseil-cpp//absl/strings",
        "@abseil-cpp//absl/types:span",
        "@quiche//:http2_core_headers_handler_interface_lib",
        "@quiche//:http2_hpack_hpack_decoder_adapter_lib",
        "@quiche//:http2_hpack_hpack_lib",
    ],
)
