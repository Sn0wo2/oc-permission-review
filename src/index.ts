import { Model, Plugin } from "@opencode/plugin"
import { minimatch } from "minimatch"

export interface Options {
  model?: string
  actions?: string[]
  review?: Array<"allow" | "ask" | "deny"> | "*"
  threshold?: number
  onFail?: "deny" | "ask"
  onError?: "allow" | "ask" | "deny"
  timeout?: number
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

type Ref = { providerID: string; id: string; variant?: string }
type Verdict = { score: number; reason?: string }
type Judge = (action: string, resources: readonly string[]) => Promise<Verdict>
type Effect = "allow" | "ask" | "deny"

export default Plugin.define({
  id: ID,
  setup: async (ctx) => {
    const { model, actions, review, threshold, timeout, onFail, onError } = ctx.options as Record<string, unknown>
    let ref: Ref | undefined
    const input = typeof model === "string" ? model.trim() : undefined
    if (input) {
      try {
        const parsed = Model.Ref.parse(input)
        ref = { providerID: parsed.providerID, id: parsed.id, ...(parsed.variant ? { variant: parsed.variant } : {}) }
      } catch {
        console.warn(`${ID}: ignoring invalid options.model "${model}"`)
      }
    }
    const listed =
      review === "*"
        ? ["allow", "ask", "deny"]
        : Array.isArray(review)
          ? review
          : typeof review === "string"
            ? [review]
            : []
    const picked = listed.filter((item): item is Effect => item === "allow" || item === "ask" || item === "deny")
    if (Array.isArray(review) && picked.length !== listed.length)
      console.warn(`${ID}: ignoring invalid options.review values`)
    const reviewEffects: Effect[] = Array.isArray(review) ? picked : picked.length > 0 ? picked : ["allow"]
    const failEffect: "deny" | "ask" = onFail === "deny" ? "deny" : "ask"
    const errorEffect: "allow" | "ask" | "deny" = onError === "ask" || onError === "deny" ? onError : "allow"
    const config = {
      ref,
      actions:
        actions === "*"
          ? ["*"]
          : Array.isArray(actions)
            ? actions.filter((action): action is string => typeof action === "string")
            : ["bash"],
      review: reviewEffects,
      threshold: Math.min(4, Math.max(0, typeof threshold === "number" && Number.isFinite(threshold) ? threshold : 2)),
      onFail: failEffect,
      onError: errorEffect,
      timeout: typeof timeout === "number" && Number.isFinite(timeout) && timeout > 0 ? timeout : 10_000,
    }

    let resolved: Promise<Judge | undefined> | undefined

    const registration = await ctx.permission.hook("evaluate", async (event) => {
      if (
        !config.review.includes(event.effect) ||
        event.resources.length === 0 ||
        !config.actions.some((pattern) => minimatch(event.action, pattern, { dot: true, nonegate: true }))
      )
        return
      if (!resolved) {
        resolved = pickJudge().catch((error) => {
          console.error(`${ID}: judge setup failed:`, error)
          resolved = undefined
          return undefined
        })
      }
      const judge = await resolved
      if (!judge) return
      let verdict: Verdict
      try {
        verdict = await judge(event.action, event.resources)
      } catch (error) {
        console.error(`${ID}: judge failed on ${event.action}:`, error)
        if (config.onError === "allow") return
        event.effect = config.onError
        event.message = `${ID}: judge failed (${error instanceof Error ? error.message : String(error)}); fell back to ${config.onError}`
        return
      }
      const fail = verdict.score >= config.threshold
      if (event.effect === "allow") {
        if (fail) {
          event.effect = config.onFail
          event.message = flagged(event.action, verdict)
        }
        return
      }
      if (!fail) {
        event.effect = "allow"
        return
      }
      if (event.effect === "ask" && config.onFail === "deny") {
        event.effect = "deny"
        event.message = flagged(event.action, verdict)
        return
      }
      if (event.effect === "ask" && !event.message) event.message = flagged(event.action, verdict)
    })

    async function pickJudge(): Promise<Judge | undefined> {
      const models = (await ctx.model.list()).data
      const requested = config.ref
      const found = requested
        ? models.find((candidate) => candidate.providerID === requested.providerID && candidate.id === requested.id)
        : models.find(
            (candidate) => candidate.enabled && candidate.status !== "deprecated" && candidate.type === "decision",
          )
      if (requested && found?.type !== "decision")
        return async (action, resources) => {
          const result = await ctx.experimental.generate.text(
            {
              model: requested,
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
            { signal: AbortSignal.timeout(config.timeout) },
          )
          const json = result.text.match(JSON_BLOCK)?.[0]
          if (!json) throw new Error("no JSON in judge reply")
          const value = JSON.parse(json) as { score?: unknown; reason?: unknown }
          const score = typeof value.score === "number" && Number.isFinite(value.score) ? value.score : undefined
          if (score === undefined) throw new Error("no numeric score in judge reply")
          const reason =
            typeof value.reason === "string" && value.reason.trim() !== "" ? value.reason.trim() : undefined
          return { score: Math.min(4, Math.max(0, score)), ...(reason ? { reason } : {}) }
        }
      if (!found) {
        console.warn(`${ID}: no decision model available; set options.model to enable review`)
        return undefined
      }
      const ref = requested ?? { providerID: found.providerID, id: found.id }
      return async (action, resources) => {
        const result = await ctx.experimental.generate.decisions(
          {
            model: ref,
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
          { signal: AbortSignal.timeout(config.timeout) },
        )
        const answer = result.answers.find((item) => item.name === "threat")
        if (answer?.type === "error") throw new Error(answer.message ?? answer.reason)
        if (answer?.type !== "score") throw new Error("missing threat answer")
        return { score: Math.min(4, Math.max(0, answer.score)) }
      }
    }

    return () => registration.dispose()
  },
})

function render(action: string, resources: readonly string[]) {
  return [
    `action: ${action}`,
    "resources:",
    ...resources.slice(0, 20).map((resource) => `- ${resource.slice(0, 500)}`),
  ].join("\n")
}

function flagged(action: string, verdict: Verdict) {
  return `${ID} flagged ${action} with threat ${verdict.score.toFixed(1)}/4${verdict.reason ? `: ${verdict.reason}` : ""}`
}
