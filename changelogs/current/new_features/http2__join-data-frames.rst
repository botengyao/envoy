Added the runtime guard ``envoy.reloadable_features.http2_join_data_frames``, which is off by default. If it is on, small
DATA frames of a stream that arrive in the same read are passed to the filter chain together, up to 32 KiB at a time.
The first DATA frame of a stream in a read is not delayed. This saves CPU when a busy peer streams many small messages.
If the buffer limit is below 32 KiB, filters that compare each piece of a body with it, such as the gRPC-JSON
transcoder, can reject a stream that they accepted before. The same can happen with an HTTP/1 peer.
