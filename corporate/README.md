# TrapAI Corporate

A control plane (one per organisation or provider) and sensor nodes (one per monitored machine).

```bash
pip install ./core ./integrations/safeai "./corporate[safeai]"
```

1. Create a tenant, an administrator and a node. The token is shown once.

   ```bash
   trapai-corporate tenant-add --data ./control acme
   trapai-corporate user-add --data ./control acme alice admin
   trapai-corporate node-enrol --data ./control acme --control-url https://trapai.example --decoy-root /srv/shared --output ./node-1
   ```

2. Run the control plane. It speaks plain HTTP on 127.0.0.1, so put a TLS proxy in front.

   ```bash
   trapai-corporate serve --data ./control
   ```

3. Move `node-1` to the monitored machine over a secure channel, then run the node there.

   ```bash
   trapai-corporate node-run --data ./node-1
   ```

4. Assign a decoy with `POST /v1/decoys`, and optionally import declared capabilities.

   ```bash
   trapai-corporate policy-import-safeai safeai-manifest.json --control-url https://trapai.example
   ```

The API is described in [docs/INTERFACE_CONTRACTS.md](../docs/INTERFACE_CONTRACTS.md).
