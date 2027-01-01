Added the runtime guard ``envoy.reloadable_features.http2_create_stream_buffers_on_demand``, which is off by default. If it
is on, the two watermark buffers of an HTTP/2 stream are only created once there is data for them. This saves memory for
streams without a body, and with oghttp2 also for streams whose data can always be sent right away.
