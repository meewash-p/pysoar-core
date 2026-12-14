# AI incident triage

Use **Run triage** on an unarchived incident. The worker runs a LangChain assistant
and posts its assessment in the incident timeline. A complete assessment backed
by observed evidence can raise or lower the severity. Incomplete evidence or a
concurrent case edit leaves severity as it was. Closed incidents get a report
without a severity change. A failed run is visible in Runs.

## Enable

### Environment and saved settings

The deployment environment still configures PostgreSQL, application secrets,
and operator-controlled AI settings. The **AI** tab stores provider keys,
models, MCP connections, and triage permissions in PostgreSQL.

| Environment variable | Used for |
| --- | --- |
| `OPENAI_API_KEY` | Upstream OpenAI features and incident triage's fallback when there is no enabled saved provider. The fallback uses the model in the selected Markdown agent. |
| `OPENAI_BASE_URL` (or `OPENAI_API_BASE`) | Optional OpenAI-compatible base URL for that triage fallback. |
| `ANTHROPIC_API_KEY`, `OLLAMA_URL`, `LLM_MODEL` | Upstream AI features such as alert summarization. |
| `TRIAGE_AGENT_DIR` | Optional override for the bundled `examples/triage` profiles directory. |
| `TRIAGE_DEFAULT_AGENT` | Optional profile ID; defaults to the first loaded profile. |
| `TRIAGE_LITELLM_URL` | The trusted LiteLLM endpoint used by an AI Triage Provider saved in Settings. |
| `AI_TRIAGE_PROVIDER_ENDPOINTS` | JSON array of approved custom provider base URLs. Apply to API and worker. The former `TRIAGE_PROVIDER_ENDPOINTS` name remains accepted. |
| `AI_TRIAGE_MCP_ENDPOINTS`, MCP bearer token variables | Approved MCP URLs and their credentials. The former `TRIAGE_MCP_ENDPOINTS` name remains accepted. |

A source run reads known settings from `.env`. For containers, pass the
values as container environment variables, for example with
`podman run --env-file .env.local …`, or through your Kubernetes deployment.
MCP bearer tokens must be in the actual process environment because the
operator chooses their variable names. Recreate containers after changing
their environment. The AI tab shows which provider configuration is active.

In **Settings → AI**, add an **AI Triage Provider** with a token and one
or more model IDs that support tool calling. Keep one provider enabled. Enter
the connection details and click **Load models**, then select the models to
add. You can also enter model IDs or aliases manually. The first enabled model
is the default. If you enable several models,
choose one next to **Run triage** on the incident. The integration's health
check tests the default model. Use an open test incident to check tool calls
and assessments for each model.

- For OpenAI, enter an OpenAI API key and a model ID such as `gpt-4o`.
- For **Google Gemini (AI Studio)**, enter an [AI Studio API key](https://aistudio.google.com/apikey)
  and leave **Base URL** blank to use Google's [Gemini API endpoint](https://ai.google.dev/gemini-api/docs/openai).
  Click **Load models** and select a model that supports function calling.
- For [Cloudflare AI Gateway](https://developers.cloudflare.com/ai-gateway/usage/rest-api/),
  enter a Cloudflare API token with **Workers AI: Read** and your Cloudflare
  account ID. Enter a model ID such as `google-ai-studio/gemini-2.5-flash`.
  Leave the gateway ID blank to use the account's default gateway.
  When the REST endpoint does not expose a model list, the UI shows suggestions
  from the public [Models.dev catalog](https://models.dev/providers/cloudflare-ai-gateway/).
  The catalog request uses no provider credentials. It does not confirm access
  for your gateway. Allow HTTPS to `models.dev` if you use this fallback.
- For [Azure OpenAI](https://learn.microsoft.com/en-us/azure/developer/ai/how-to/switching-endpoints),
  enter the resource URL or its `/openai/v1` base URL and use the Azure API key.
  Enter the actual deployment name when it differs from the listed model ID.
- For [LiteLLM Gateway](https://docs.litellm.ai/docs/proxy/quick_start), set
  the gateway base URL in Settings and use its key and model aliases. Existing
  deployments can leave the URL blank to use `TRIAGE_LITELLM_URL`.
- For **Custom OpenAI-compatible API**, enter the base URL up to the API
  version or prefix, for example `https://gateway.example.net/v1`. Select
  bearer authentication, a named API key header, or no authentication.

Approve exact custom base URLs on both API and worker before entering them
in the UI, including OpenAI and Gemini overrides and nonstandard Azure
endpoints:

```dotenv
AI_TRIAGE_PROVIDER_ENDPOINTS=["https://gateway.example.net/v1","http://litellm:4000"]
```

Default OpenAI, Gemini, and account-derived Cloudflare URLs and standard Azure
resource URLs are built in. Azure custom endpoints use the v1 Chat Completions
contract. Discovery calls `GET <base URL>/models`. Use manual IDs when a
gateway has no model list. Use **Run health check** after saving to check chat
completion, and run test triage to check function calling.

The model and gateway must support OpenAI-compatible chat completions and
function calling through a full exchange of tool calls and results.

All listed models share the provider credential. The default
`examples/triage/agents/soc-triage.md` profile is loaded automatically, and a
saved provider's model list takes precedence over its Markdown model. The token
is stored with the connection in PostgreSQL and omitted from API responses.
Editing the model list leaves the stored key in place. Enter a replacement key
when changing the provider or Cloudflare endpoint.

### Configure Markdown assistants

The default image includes `examples/triage`, and `TRIAGE_AGENT_DIR` defaults to
that directory. No path configuration is required. Its `soc-triage` profile
uses `gpt-4o-mini` when triage uses `OPENAI_API_KEY`; a saved AI Triage Provider's
selected model takes precedence.

To customize profiles and skills, copy `examples/triage` into an
operator-owned configuration directory, edit the Markdown files, then mount it
read-only and set `TRIAGE_AGENT_DIR` to the mount path. For example:

```bash
docker build -t opensoar .
docker run --name opensoar -p 8000:8000 \
  -e DATABASE_URL -e JWT_SECRET -e API_KEY_SECRET -e OPENAI_API_KEY \
  -e TRIAGE_AGENT_DIR=/app/triage \
  --mount "type=bind,src=$PWD/triage,dst=/app/triage,readonly" opensoar
```

In a split deployment, mount a custom directory at the same path in both the
API and worker and set `TRIAGE_AGENT_DIR` in both. The default image already
contains the default profiles in both roles. Give the worker access to the
configured provider and MCP endpoints. For a Python or Celery install, install
`pip install -e '.[triage]'` in the API and worker environments. Let older
workers drain before enabling triage on a deployment that uses an existing
queue. Update both the API and worker before submitting a triage run with an
explicit model selection.

Triage is available on core deployments without optional OpenSOAR plugins.
It requires incident read and update, alert and observable read, AI use, and
playbook execution permissions. Environment configuration can use the bundled
profile with `OPENAI_API_KEY`; `TRIAGE_AGENT_DIR` is needed only for a custom
profile directory.

## Customize

Create a Markdown file per assistant under `agents/`. Its filename is the ID.
The YAML frontmatter takes `description`, `model`, an optional list of
`skills`, and an optional list of MCP `tools`. The Markdown body contains the
assistant instructions. Each skill lives at `skills/<id>/SKILL.md` with
`name` and `description` frontmatter and its process in the body. Use
`TRIAGE_DEFAULT_AGENT` to choose the initial selection when there are several.

### Tool definitions

OpenSOAR's Python tool definitions live in `src/opensoar/triage/tools/`.
`incident.py` defines `list_evidence`, `read_evidence`, and `scratchpad`.
`mcp.py` turns approved server tools into case-scoped lookups. Both use
LangChain's `@tool` decorator, with typed arguments for the model-facing schema.

For a tool shipped with OpenSOAR, put its implementation in that directory
and explicitly register the decorated function in the worker's tool list
in `src/opensoar/triage/agent.py`. For tools managed by an MCP server,
implement the operation on the server and select its registered name in the
agent's Markdown. Keep endpoint credentials and incident access checks in
trusted code.

### MCP servers

To configure an MCP server in the UI, approve its exact HTTPS URL in the
deployment variable `AI_TRIAGE_MCP_ENDPOINTS`. The value is a JSON object mapping
each URL to its bearer token environment variable name, or `null` for an
endpoint without authentication. For example:

```dotenv
AI_TRIAGE_MCP_ENDPOINTS={"https://inventory.example.net/mcp":"AI_TRIAGE_INVENTORY_TOKEN"}
```

Set this mapping and the token on the API and worker. Use a read-only token.
In **Settings → AI → Add connection**, select **AI Triage MCP Server** and use
the sample config. Enter the endpoint and register its approved read-only
lookups. Use **Run health check** to check that the server lists those tools.
Each agent's Markdown controls which registered tools it receives. Use
`tools: [inventory.lookup_host]` for a subset, omit `tools` for all approved
lookups, or use `tools: []` for none. Skills supply instructions and do not
grant tool access. The default assistant receives the approved lookups from
enabled saved MCP servers. Limit worker egress to the approved destinations
and apply a separate egress policy to MCP servers for their upstream calls.

For file-based configuration, copy `mcp.toml.example` to `mcp.toml` in the mounted triage
directory. Add a `[servers.<name>]` block for each HTTPS MCP server. Set its
endpoint and, if required, its bearer token environment variable name. Then
add tools such as `inventory.lookup_host` to a profile's `tools` list.
Supply the token to the worker through an environment variable that starts
with `AI_TRIAGE_`. Existing `TRIAGE_` token names remain supported.

Each approved MCP tool accepts one string argument configured by `argument`.
Use `scope = "asset"` for observed hostnames or IPs and `scope = "indicator"`
for observed IPs, domains, or hashes. The worker checks the value against the
current case before calling the tool. Set `response_fields` on each tool to the
top-level scalar fields the model provider and incident readers may see.
The MCP tool must return structured output. Use read-only credentials and
small, noninteractive lookup tools. Alert evidence uses selected fields.

### Troubleshoot runs

Open **View run** next to **Run triage** to see model calls, MCP discovery,
lookups, evidence reads, assessment validation, and sanitized failures. The same
steps are logged by the worker as they complete. The incident comment gives the
assessment and supporting evidence. The trace omits model transcripts, private
reasoning, tool arguments and responses, and credentials.

Reports are attributed to AI triage and include evidence references and an audit record.
Severity changes require a citation to linked evidence or an approved MCP lookup.
Incomplete or stale assessments leave the severity unchanged and record a comment.

### Incident evidence and scratchpad

The agent can page through the incident, its linked alert and observable
records, and its visible timeline. Record reads are bounded per call and
long text has a continuation offset. Raw alert payloads and opaque integration
metadata stay out of the model context. For live logs, register a read-only
MCP lookup for your log source. It accepts an observed asset or indicator
and returns a bounded excerpt.

The agent can write and read one temporary text scratchpad for its run.
The worker chooses the file path and removes the scratchpad when the run ends.
The assessment is saved on the incident timeline.

## Permissions and isolation

Once a model provider is configured, analysts can run triage on incidents they
can access. Only global admins manage AI settings. The API checks access at
submission. The worker checks it when reading evidence and before recording
the result. The severity checkbox controls whether an assessment can update
severity.

Provider and MCP clients refuse redirects. The agent chooses a registered
lookup, and the worker chooses the endpoint and credentials. MCP servers
operate in their own security boundary, so register endpoints and credentials
limited to read-only incident lookups. The agent has only the evidence,
scratchpad and registered lookup tools.

### Kubernetes

The application restricts the destinations it chooses for triage. A cluster
network policy is needed to restrict the pod itself. Use the same image in
`all` mode for a single pod, or run the same image with
`python -m opensoar.runner worker` in a separate worker pod. Split pods when
the API and worker need different egress policies. Include any other
destinations used by normal workers or their playbooks in the worker policy.

[NsJail](https://github.com/google/nsjail) can isolate a separate Linux process
with namespaces and resource limits. A network namespace can isolate networking;
domain filtering is enforced separately by a DNS-aware CNI or an egress proxy.
The triage worker runs as a regular restricted container with no agent shell.

Apply the following settings to the pod template and container. Use the
numeric UID and GID of `opensoar` in your image (check with
`podman run --rm --entrypoint id IMAGE opensoar`).

```yaml
spec:
  automountServiceAccountToken: false
  securityContext:
    runAsNonRoot: true
    runAsUser: 999  # Replace with the image's UID.
    runAsGroup: 999 # Replace with the image's GID.
    fsGroup: 999    # Use the same GID for the scratch volume.
    seccompProfile:
      type: RuntimeDefault
  volumes:
    - name: scratch
      emptyDir:
        medium: Memory
        sizeLimit: 64Mi
  containers:
    - name: opensoar
      securityContext:
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        capabilities:
          drop: ["ALL"]
      env:
        - name: TMPDIR
          value: /tmp
      volumeMounts:
        - name: scratch
          mountPath: /tmp
      resources:
        requests:
          cpu: 250m
          memory: 256Mi
        limits:
          cpu: "1"
          memory: 1Gi
```

The resource limits are enforced by the container runtime using cgroups.
The read-only root filesystem controls writes; it does not hide readable
image files from the app process. The model has no filesystem tool.
Mount any operator profiles as read-only. Avoid host mounts and privileged
containers. See the [Kubernetes security context guide](https://kubernetes.io/docs/tasks/configure-pod-container/security-context/).

Use deny-by-default egress. Permit DNS, PostgreSQL, and only the model and
MCP destinations you need. If the cluster uses Cilium, start with the
FQDN policy example in `deploy/examples/ai-egress.cilium.yaml` and
adapt its labels, DNS names, ports, and provider. Kubernetes NetworkPolicy
alone accepts pod/namespace selectors and IP blocks. For changing external
hostnames without a DNS-aware CNI, use an existing allowlisting egress
gateway and allow the pod to reach only that gateway and its cluster dependencies.
Apply the appropriate policy to the API pod too if it runs connection checks.
Verify both allowed and denied connections from the deployed pods.
See [Kubernetes NetworkPolicy](https://kubernetes.io/docs/concepts/services-networking/network-policies/)
and [Cilium DNS policies](https://docs.cilium.io/en/stable/security/dns/).
