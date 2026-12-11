# AI incident triage

Use **Run triage** on an open incident. The worker runs a LangChain assistant
and posts its assessment in the incident timeline. A complete assessment backed
by observed evidence can raise or lower the severity. Incomplete evidence or a
concurrent case edit leaves severity as it was. A failed run is visible in Runs.

## Enable

1. Copy `examples/triage` into an operator-owned configuration directory.
2. Set `model` in `agents/soc-triage.md` to an approved OpenAI model that supports
   tool calling. Supply `OPENAI_API_KEY` through your deployment secrets.
3. Use the default deployment image. Mount the directory read-only
   and set `TRIAGE_AGENT_DIR` to the mount path. For example:

   ```bash
   docker build -t opensoar .
   docker run --name opensoar -p 8000:8000 \
     -e DATABASE_URL -e JWT_SECRET -e API_KEY_SECRET -e OPENAI_API_KEY \
     -e TRIAGE_AGENT_DIR=/app/triage \
     --mount "type=bind,src=$PWD/triage,dst=/app/triage,readonly" opensoar
   ```

In a split deployment, set `TRIAGE_AGENT_DIR` and mount the same directory in
both containers. Give the worker access to the configured provider and MCP
endpoints. For a Python or Celery install, install `pip install -e '.[triage]'`
in the API and worker environments. Let older workers drain before enabling
triage on a deployment that uses an existing queue.

Triage is available on core deployments without optional OpenSOAR plugins.
It requires incident read and update, alert and observable read, AI use, and
playbook execution permissions. Leaving `TRIAGE_AGENT_DIR` unset disables it.

## Customize

Create a Markdown file per assistant under `agents/`. Its filename is the ID.
The YAML frontmatter takes `description`, `model`, an optional list of
`skills`, and an optional list of MCP `tools`. The Markdown body contains the
assistant instructions. Each skill lives at `skills/<id>/SKILL.md` with
`name` and `description` frontmatter and its process in the body. Use
`TRIAGE_DEFAULT_AGENT` to choose the initial selection when there are several.

To connect MCP, copy `mcp.toml.example` to `mcp.toml`, set the actual HTTPS
endpoint and secret environment variable name, then add a tool such as
`inventory.lookup_host` to a profile's `tools` list. MCP credential variable
names start with `TRIAGE_`.

Each approved MCP tool accepts one string argument configured by `argument`.
Use `scope = "asset"` for observed hostnames or IPs and `scope = "indicator"`
for observed IPs, domains, or hashes. The worker checks the value against the
current case before calling the tool. Set `response_fields` on each tool to the
top-level scalar fields the model provider and incident readers may see.
The MCP tool must return structured output. Use read-only credentials and
small, noninteractive lookup tools. Alert evidence uses selected fields.

Reports are attributed to AI triage and include evidence references and an audit
record. The existing run page tracks execution without storing model transcripts.
Severity changes require a citation to linked evidence or an approved MCP lookup.
Incomplete or stale assessments leave the severity unchanged and record a comment.
