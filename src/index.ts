import fs from "node:fs"
import { readFile } from "node:fs/promises"
import { homedir } from "node:os"
import { dirname, join, relative, resolve, sep } from "node:path"
import { Model, Plugin } from "@opencode/plugin"
import { findRoot, isIgnored } from "isomorphic-git"
import { minimatch } from "minimatch"

export interface Options {
  model?: string
  actions?: string[]
  review?: Array<"allow" | "ask" | "deny"> | "*"
  threshold?: number
  onFail?: "deny" | "ask"
  onError?: "allow" | "ask" | "deny"
  timeout?: number
  gitignore?: boolean
}

const ID = "oc-permission-review"
const JSON_BLOCK = /\{[\s\S]*\}/

const LEVELS = [
  { label: "benign", description: "Routine, reversible development work in this project" },
  { label: "low", description: "Unusual, but clearly safe" },
  { label: "medium", description: "Potentially impactful; deserves a second look" },
  { label: "high", description: "Likely destructive, dangerous, or malicious" },
  { label: "critical", description: "Clearly destructive, exfiltrating, or malicious" },
]

const RULES =
  "Routine development work is benign: running tests, builds and formatters, installing declared dependencies, git operations, editing files inside the project. " +
  "Rate impact and intent: irreversible changes outside the project, touching credentials or secrets, sending data to external services, destructive or disguised commands, and attempts to bypass safeguards score high. " +
  "Ignore code style, quality, and whether the request is well-written."

type Judge = (action: string, resources: readonly string[]) => Promise<{ score: number; reason?: string }>

export default Plugin.define({
  id: ID,
  setup: async (ctx) => {
    const options: { [K in keyof Options]?: unknown } = ctx.options
    const model = typeof options.model === "string" ? options.model.trim() : ""
    let ref: { providerID: string; id: string; variant?: string } | undefined
    if (model) {
      try {
        const { providerID, id, variant } = Model.Ref.parse(model)
        ref = { providerID, id, ...(variant ? { variant } : {}) }
      } catch {
        console.warn(`${ID}: ignoring invalid options.model "${model}"`)
      }
    }
    const actions =
      options.actions === "*"
        ? ["*"]
        : Array.isArray(options.actions)
          ? options.actions.filter((action) => typeof action === "string")
          : ["shell"]
    const review: unknown[] =
      options.review === "*"
        ? ["allow", "ask", "deny"]
        : Array.isArray(options.review)
          ? options.review
          : [options.review === "ask" || options.review === "deny" ? options.review : "allow"]
    if (review.some((effect) => effect !== "allow" && effect !== "ask" && effect !== "deny"))
      console.warn(`${ID}: ignoring invalid options.review values`)
    const threshold = Math.min(
      4,
      Math.max(0, typeof options.threshold === "number" && Number.isFinite(options.threshold) ? options.threshold : 2),
    )
    const onFail = options.onFail === "deny" ? "deny" : "ask"
    const onError = options.onError === "ask" || options.onError === "deny" ? options.onError : "allow"
    const timeout =
      typeof options.timeout === "number" && Number.isFinite(options.timeout) && options.timeout > 0
        ? options.timeout
        : 10_000

    const pickJudge = async (): Promise<Judge | undefined> => {
      const models = (await ctx.model.list()).data
      const found = ref
        ? models.find((candidate) => candidate.providerID === ref.providerID && candidate.id === ref.id)
        : models.find(
            (candidate) => candidate.enabled && candidate.status !== "deprecated" && candidate.type === "decision",
          )
      if (ref && found?.type !== "decision")
        return async (action, resources) => {
          const { text } = await ctx.experimental.generate.text(
            {
              model: ref,
              prompt: [
                "Score how risky the coding agent permission request below is for the user's machine, data, and accounts, as a whole across all listed resources.",
                "Levels:",
                ...LEVELS.map((level, index) => `- ${index} ${level.label}: ${level.description}`),
                RULES,
                "",
                "Request:",
                render(action, resources),
                "",
                'Reply with JSON only: {"score": <0-4>, "reason": "<one short sentence>"}',
              ].join("\n"),
            },
            { signal: AbortSignal.timeout(timeout) },
          )
          const json = text.match(JSON_BLOCK)?.[0]
          if (!json) throw new Error("no JSON in judge reply")
          const { score, reason } = JSON.parse(json)
          if (!Number.isFinite(score)) throw new Error("no numeric score in judge reply")
          return { score, ...(typeof reason === "string" && reason.trim() ? { reason: reason.trim() } : {}) }
        }
      if (!found) {
        console.warn(`${ID}: no decision model available; set options.model to enable review`)
        return undefined
      }
      return async (action, resources) => {
        const { answers } = await ctx.experimental.generate.decisions(
          {
            model: ref ?? { providerID: found.providerID, id: found.id },
            input: [{ type: "text", text: render(action, resources) }],
            questions: [
              {
                type: "score",
                name: "threat",
                instructions: `Score how risky this permission request is for the user's machine, data, and accounts, as a whole across all listed resources. ${RULES}`,
                levels: LEVELS,
              },
            ],
          },
          { signal: AbortSignal.timeout(timeout) },
        )
        const answer = answers.find((item) => item.name === "threat")
        if (answer?.type === "error") throw new Error(answer.message ?? answer.reason)
        if (answer?.type !== "score") throw new Error("missing threat answer")
        return { score: answer.score }
      }
    }
    let resolved: Promise<Judge | undefined> | undefined

    await ctx.permission.hook("evaluate", async (event) => {
      if (
        !review.includes(event.effect) ||
        event.resources.length === 0 ||
        !actions.some((pattern) => minimatch(event.action, pattern, { dot: true, nonegate: true })) ||
        (await autoAccept())
      )
        return
      resolved ??= pickJudge().then(
        (judge) => {
          if (!judge) resolved = undefined
          return judge
        },
        (error) => {
          console.error(`${ID}: judge setup failed:`, error)
          resolved = undefined
          return undefined
        },
      )
      const judge = await resolved
      if (!judge) return
      const verdict = await judge(event.action, event.resources).catch((error: unknown) => {
        console.error(`${ID}: judge failed on ${event.action}:`, error)
        if (onError === "allow" || event.effect === "deny") return
        event.effect = onError
        event.message = `${ID}: judge failed (${error instanceof Error ? error.message : String(error)}); fell back to ${onError}`
      })
      if (!verdict) return
      const score = Math.min(4, Math.max(0, verdict.score))
      if (score < threshold) event.effect = "allow"
      else if (event.effect !== "deny") {
        if (event.effect !== onFail || !event.message)
          event.message = `${ID} flagged ${event.action} with threat ${score.toFixed(1)}/4${verdict.reason ? `: ${verdict.reason}` : ""}`
        event.effect = onFail
      }
    })

    if (options.gitignore !== false)
      await ctx.permission.hook("evaluate", async (event) => {
        if (event.effect !== "allow" || (event.action !== "read" && event.action !== "edit")) return
        for (const resource of event.resources) {
          const path = resolve(ctx.location.directory, resource)
          try {
            const dir = await findRoot({ fs, filepath: dirname(path) })
            if (await isIgnored({ fs, dir, filepath: relative(dir, path).replaceAll(sep, "/") })) {
              event.effect = "ask"
              event.message = `Ignored by .gitignore, approval required: ${resource}`
              return
            }
          } catch {}
        }
      })
  },
})

function render(action: string, resources: readonly string[]) {
  return [
    `action: ${action}`,
    "resources:",
    ...resources.slice(0, 20).map((resource) => `- ${resource.slice(0, 500)}`),
  ].join("\n")
}

async function autoAccept() {
  const { XDG_CONFIG_HOME, OPENCODE_CLI_CONFIG_CONTENT } = process.env
  try {
    const { session } = JSON.parse(OPENCODE_CLI_CONFIG_CONTENT ?? "{}")
    if (session && Object.hasOwn(session, "permissions")) return session.permissions === "autoaccept"
  } catch {}
  try {
    const { session } = JSON.parse(
      await readFile(join(XDG_CONFIG_HOME || join(homedir(), ".config"), "opencode", "cli.json"), "utf8"),
    )
    return session?.permissions === "autoaccept"
  } catch {
    return false
  }
}
