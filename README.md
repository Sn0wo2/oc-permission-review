# oc-permission-review

> OpenCode2 plugin that reviews tool permissions with a judge model, scoring the threat and pardoning safe requests, escalating or pardoning risky ones.

## How it works

The plugin hooks OpenCode2's permission `evaluate` hook. Requests are judged against a threat score from 0 (benign) to 4 (critical); a score at or above the threshold counts as a fail. What gets judged is controlled by `review`:

- `allow` (default): requests the permission rules would auto-allow. A fail escalates them to `onFail` (`ask` by default, or `deny`), with the score and reason in the approval message.
- `ask`: requests a rule sends to approval. A fail keeps them at `ask` (with the score attached) or escalates to `deny` when `onFail` is `deny`; a safe verdict pardons them to `allow`, so routine work stops prompting.
- `deny`: denies already set by earlier plugin hooks. A safe verdict pardons them to `allow`; a fail keeps the deny untouched.

Two kinds of deny are out of reach and always stay denied: denies that remove a skill, MCP server, or whole tool from the model context (the model never calls them, so no request is ever generated), and denies from permission rules, which OpenCode short-circuits in core before plugin hooks run. The managed policy plugin registers after user plugins, so its `tool.use` denies also win over a pardon.

Judges run through OpenCode's own API, so credentials are resolved by the server:

- Decision models (`type: "decision"`) are asked through the decisions API with a five-level `score` question. This covers Jev (`opencode/jev-*` via the Console connection) and the Gemini and OpenAI decision endpoints. Without configuration, the first enabled decision model in the catalog is used.
- Any other configured model receives a compact JSON prompt through the text generation API.

If the judge fails or times out, the request keeps its precomputed effect and `onError` applies (default `allow`, so a broken judge never blocks work).

## Install

Requires OpenCode `v2.2.4` or later.

Add the package to your OpenCode2 `opencode.json` / `opencode.jsonc`:

```jsonc
{
  "$schema": "https://opencode.ai/config.json",
  "plugins": [
    {
      "package": "github:Sn0wo2/oc-permission-review",
      "options": {
        "review": ["allow", "ask"],
        "threshold": 2,
        "onFail": "ask"
      }
    }
  ]
}
```

## Configure

| Option      | Default                      | Description                                                                                                                                                                             |
| ----------- | ---------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `model`     | first enabled decision model | Judge model as `provider/model` or `provider/model#variant`. Decision-type models (Jev, the Gemini and OpenAI decision endpoints) use the decisions API; chat models get a JSON prompt. |
| `actions`   | `["bash"]`                   | Permission actions to review, matched with `*` and `?` wildcards (e.g. `["bash", "mcp_*"]`, or `["*"]` for all).                                                                        |
| `review`    | `["allow"]`                  | Precomputed effects to judge: `allow`, `ask`, `deny`, or `"*"` for all. See above for what each does.                                                                                   |
| `threshold` | `2`                          | Escalate when the threat score reaches this level, from 0 (benign) to 4 (critical).                                                                                                     |
| `onFail`    | `"ask"`                      | Effect for a request whose score reaches the threshold: `"ask"` or `"deny"`.                                                                                                            |
| `onError`   | `"allow"`                    | Effect when the judge fails or times out: `"allow"`, `"ask"`, or `"deny"`.                                                                                                              |
| `timeout`   | `10000`                      | Milliseconds budget for one judge call.                                                                                                                                                 |

To lower the false-positive rate, keep `onFail` at `"ask"` (a human decides) and raise `threshold`; to hard-block, set `"onFail": "deny"`.
