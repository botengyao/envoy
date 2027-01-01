Reduced the CPU and memory usage of oghttp2 (``envoy.reloadable_features.http2_use_oghttp2``) with a patch for QUICHE and
changes to the HTTP/2 codec. With both libraries, a DATA payload of at least 8 KiB that makes up at least half of a slice of the
read buffer now refers to that slice instead of being copied, and can keep twice its size in memory. With oghttp2, trailers no
longer wait for the flow control window of the peer, repeated header names keep their order, and a write that exceeds the buffer
limit of its stream only triggers the watermark callbacks if the part that cannot be sent right away exceeds it.
