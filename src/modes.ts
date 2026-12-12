export const modes = {
  prompt: ["Native", "Prompt", "Keep OpenCode decisions and Git ignore checks"],
  default: ["Judge", "Default", "Review configured actions"],
  auto: ["Judge", "Auto", "Review approval requests by default"],
  modelless: ["Local", "Modelless", "Approve routine reads and inspections"],
  fullAccess: ["Local", "Full access", "Allow unmatched requests; respect native rules"],
  acceptEdits: ["Local", "Accept edits", "Approve ordinary project edits"],
  plan: ["Restricted", "Plan", "Read-only tools; no shell"],
  dontAsk: ["Restricted", "Don’t ask", "Deny requests requiring approval"],
} as const

export const rpc = {
  id: "oc-permission-review",
  methods: {
    mode: {
      input: {
        type: "object",
        properties: {
          sessionID: { type: "string", minLength: 1 },
          mode: { type: "string", enum: ["inherit", ...Object.keys(modes)] },
        },
        required: ["sessionID"],
        additionalProperties: false,
      },
      output: { type: "string" },
    },
  },
  events: {},
} as const
