<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Role: the user-facing page "Updates and publish nodes from anywhere" (#686, D410). Published at /docs/reference/remote-actions/. It says what the code does today: the update actions and the publish node assignment on the server machine, from another machine, over the HTTP API and over MCP, with the scope and the grant each needs. -->
# Updates and publish nodes from anywhere

Manage server updates and Publish nodes from another computer, a script or an AI tool.

Manage server updates from the web app, a command line, a script or an AI tool. Use the command line, HTTP API or MCP to manage Publish nodes.

You can work on the server machine or from another computer. Each way runs the same action, the server checks it the same way, and it is recorded.

## Who may do what

| Actions | You need | A key needs |
|---|---|---|
| Read the update state and history | The owner or an administrator | `settings:read` |
| Check, apply, roll back, cancel, change update settings | The owner or an administrator | `settings:write` |
| List publish nodes | The owner, an administrator, or a Mesh role with `mesh.manage_nodes` | `mesh:read` |
| Mark or unmark a publish node | The owner, an administrator, or a Mesh role with `mesh.manage_nodes` that covers every tag of the node | `mesh:write` |

A key acts for the person who approved it and holds no more than that person does. A person who is removed loses both at once.

A node with no tag needs a role that is not limited to a tag. A list shows only the nodes your role covers. Only a Linux node installed as root can become a publish node.

## What proof is asked

- **In the app:** ordinary changes use the browser admin window. It is 60 minutes by default. The owner can set it to 5–1440 minutes. Some actions, such as removing a managed host, ask for their own tap each time.
- **With a key:** ordinary changes use the scopes you approved. An action that needs its own tap returns an approval link for that exact action.
- **On the server machine:** root, or the account the server runs as, needs no passkey.

## From the server machine

```
infraternal server update status
infraternal server update settings --automatic off
infraternal publish node mark web01
```

## From another machine

Sign in once with the scopes you need, then add `--server` to the same commands.

```
infraternal sign-in https://infra.example.org --scope settings:write --scope settings:read
infraternal server update apply --server https://infra.example.org
```

`apply` and `rollback` wait for the outcome, which needs `settings:read`. With `--no-wait` they need only `settings:write`. If the server does not answer such a request, the command says that it is unknown whether the switch started.

A roll back loses what was written since the last update, so with a key you name the version you go back to: `infraternal server update rollback <version> --server https://infra.example.org`. `server update status` shows it.

## Over the HTTP API

Send the key as a bearer token to `POST /v1/actions/<action id>` with the action's JSON input.

| Action id | Input |
|---|---|
| `release.update.status` | `{}` |
| `release.update.check` | `{}` or `{"version": "…"}` |
| `release.update.apply` | `{}` or `{"version": "…"}` |
| `release.update.rollback` | `{"version": "…"}`: the version the status says it goes back to |
| `release.update.cancel` | `{}` |
| `release.update.history` | `{}` |
| `release.update.settings` | `{"automatic": false}`, `{"quiet_minutes": 30}` or both |
| `mesh.publish.assignment.list` | `{}` |
| `mesh.publish.assignment.mark` | `{"node": "web01"}` |
| `mesh.publish.assignment.unmark` | `{"node": "web01"}` |

A refused call says `not permitted`, here and on every other surface. Over HTTP it answers 403. A key may make 30 calls a minute.

## From an AI tool

`infraternal mcp` is an MCP server: the AI tool starts it and talks to it over standard input and output. Sign in on that machine first, with only the scopes the tool should have.

```
infraternal mcp --server https://infra.example.org
```

Its tools are the actions above, with `_` in place of each `.` in the id, such as `release_update_status`. The session tools of `infraternal sessions mcp` will move into this server.
