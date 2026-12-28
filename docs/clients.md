# Connecting clients

There are two ways to connect:

- **HTTP or HTTPS.** netquerymcp runs once, and any number of clients connect with a
  [bearer token](setup.md#tokens). Use this for several people or computers.
- **stdio.** The client starts netquerymcp itself, on the same computer. Nothing else is needed.

The HTTP examples use this address and keep the token in a variable, so that it stays out of files
that you may commit:

```console
export NETQUERY_TOKEN="netquery_..."
```

Replace `https://tools.example.com:8137/mcp` with your own address. On the same computer that is
`http://127.0.0.1:8137/mcp`.

- [GitHub Copilot in VS Code](#github-copilot-in-vs-code)
- [GitHub Copilot CLI](#github-copilot-cli)
- [Claude Code](#claude-code)
- [OpenCode](#opencode)
- [Other clients](#other-clients)

## GitHub Copilot in VS Code

Put this in `.vscode/mcp.json`, or in your profile with the command *MCP: Open User Configuration*.
VS Code asks for the token once and stores it safely.

```json
{
  "inputs": [
    {
      "type": "promptString",
      "id": "netquery-token",
      "description": "Token for netquerymcp",
      "password": true
    }
  ],
  "servers": {
    "netquery": {
      "type": "http",
      "url": "https://tools.example.com:8137/mcp",
      "headers": {
        "Authorization": "Bearer ${input:netquery-token}"
      }
    }
  }
}
```

With stdio:

```json
{
  "servers": {
    "netquery": {
      "type": "stdio",
      "command": "netquerymcp",
      "args": ["stdio"]
    }
  }
}
```

Choose *Agent* in the chat, and check the server under the tools button.

## GitHub Copilot CLI

```console
copilot mcp add --transport http \
  --header "Authorization: Bearer $NETQUERY_TOKEN" \
  netquery https://tools.example.com:8137/mcp
```

This writes the token to `~/.copilot/mcp-config.json`, which then looks like this:

```json
{
  "mcpServers": {
    "netquery": {
      "type": "http",
      "url": "https://tools.example.com:8137/mcp",
      "headers": {
        "Authorization": "Bearer netquery_..."
      },
      "tools": ["*"]
    }
  }
}
```

With stdio:

```console
copilot mcp add netquery -- netquerymcp stdio
```

Copilot CLI does not read `.vscode/mcp.json`.

## Claude Code

```console
claude mcp add --transport http netquery https://tools.example.com:8137/mcp \
  --header "Authorization: Bearer $NETQUERY_TOKEN"
```

Add `--scope user` to have it in all your projects. To share it with a team, commit this `.mcp.json`.
Each person sets `NETQUERY_TOKEN` to a token of their own.

```json
{
  "mcpServers": {
    "netquery": {
      "type": "http",
      "url": "https://tools.example.com:8137/mcp",
      "headers": {
        "Authorization": "Bearer ${NETQUERY_TOKEN}"
      }
    }
  }
}
```

With stdio:

```console
claude mcp add netquery -- netquerymcp stdio
```

`claude mcp list` shows whether the connection works.

## OpenCode

In `opencode.json`, in the project or in `~/.config/opencode/`:

```json
{
  "$schema": "https://opencode.ai/config.json",
  "mcp": {
    "servers": {
      "netquery": {
        "type": "remote",
        "url": "https://tools.example.com:8137/mcp",
        "oauth": false,
        "headers": {
          "Authorization": "Bearer {env:NETQUERY_TOKEN}"
        }
      }
    }
  }
}
```

With stdio:

```json
{
  "$schema": "https://opencode.ai/config.json",
  "mcp": {
    "servers": {
      "netquery": {
        "type": "local",
        "command": ["netquerymcp", "stdio"]
      }
    }
  }
}
```

OpenCode 1 has no `servers` level. There, put `"netquery": { ... }` directly under `"mcp"`.
`opencode mcp list` shows whether the connection works.

## Other clients

Most take one of these two forms:

```json
{
  "mcpServers": {
    "netquery": {
      "type": "http",
      "url": "https://tools.example.com:8137/mcp",
      "headers": {
        "Authorization": "Bearer netquery_..."
      }
    }
  }
}
```

```json
{
  "mcpServers": {
    "netquery": {
      "command": "netquerymcp",
      "args": ["stdio"]
    }
  }
}
```

To try the connection without a client:

```console
curl -s https://tools.example.com:8137/mcp \
  -H "Authorization: Bearer $NETQUERY_TOKEN" \
  -H "Content-Type: application/json" \
  -H "Accept: application/json, text/event-stream" \
  -d '{
  "jsonrpc": "2.0",
  "id": 1,
  "method": "initialize",
  "params": {
    "protocolVersion": "2025-06-18",
    "capabilities": {},
    "clientInfo": {
      "name": "curl",
      "version": "1"
    }
  }
}'
```

A wrong or missing token gives status 401.

## If it does not connect

| What you see | What to do |
|---|---|
| 401 | The token is wrong, removed or has run out. See `netquerymcp token list` |
| A certificate error | The client does not trust your certificate, see [HTTPS](setup.md#https) |
| Connection refused | Start the server with `--listen 0.0.0.0:8137` if the client is on another computer |
| Command not found, with stdio | Give the full path, from `which netquerymcp` or `where netquerymcp` |
| A test is missing | Tests for logins and services only show up once they are [set up](setup.md#logins) |
