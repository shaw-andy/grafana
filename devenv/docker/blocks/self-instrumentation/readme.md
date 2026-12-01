# Self Instrumentation

To run this source, in the Grafana repo root:

```
make devenv sources=self-instrumentation
```

This will setup Prometheus, Loki, Tempo, and Pyroscope. Their ports are only published on `127.0.0.1`.

The Faro receiver on port 12347 refuses every payload that does not carry the key in `FARO_API_KEY`, and only accepts browser requests from `http://localhost:3000` (override with `FARO_ALLOWED_ORIGIN`). Generate a key and export it before starting the block:

```bash
export FARO_API_KEY="$(openssl rand -hex 32)"
make devenv sources=self-instrumentation
```

You then need to run Grafana with those added config, setting `api_key` to the same value as `FARO_API_KEY` (or start Grafana with `GF_LOG_FRONTEND_API_KEY="$FARO_API_KEY"`):

```ini
[log.file]
format = json

[log.frontend]
enabled = true
custom_endpoint=http://localhost:12347/collect
api_key = <value of FARO_API_KEY>

[tracing.opentelemetry.otlp]
address = localhost:4317
insecure = true
```

To collect profiles with pyroscope, you need to run Grafana with the following env vars:

```bash
export GF_DIAGNOSTICS_PROFILING_ENABLED=true
export GF_DIAGNOSTICS_PROFILING_ADDR=0.0.0.0
make run
```

To enable profiling in your plugin add the following to your `custom.ini`:

```ini
[plugin.grafana-bigquery-datasource]
profiling_enabled = true
profiling_port = 6161
profiling_block_rate = 1
profiling_mutex_rate = 1
```

and the following to your `config.alloy` in the `pyroscope.scrape.targets` section:

```yaml
  {"__address__" = "host.docker.internal:6161", "service_name"="grafana-bigquery-datasource"},
```
