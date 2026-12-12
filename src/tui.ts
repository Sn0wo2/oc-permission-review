import type { Plugin } from "@opencode/plugin/tui"

import { modes, rpc } from "./modes.js"

const ID = rpc.id

export default {
  id: ID,
  setup(ctx) {
    ctx.keymap.layer(() => {
      return {
        commands: [
          {
            id: `${ID}.mode`,
            title: "Permission mode",
            group: "Session",
            palette: true,
            slash: { name: "permission-mode" },
            async run() {
              const route = ctx.ui.router.current()
              if (route.type !== "session")
                return ctx.ui.toast.show({ message: "Open a session first", variant: "info" })
              try {
                const client = ctx.client.rpc(rpc)
                const location = ctx.location ? { location: ctx.location } : {}
                const sessionID = route.sessionID
                const current = await client.mode({ sessionID }, location)
                const mode = await ctx.ui.dialog.select<string>({
                  title: "Permissions · Session & subagents",
                  placeholder: "Search modes",
                  current: String(current),
                  options: [
                    {
                      title: "Inherit",
                      value: "inherit",
                      category: "Session",
                      description: "Follow parent or configured mode",
                    },
                    ...Object.entries(modes).map(([value, [category, title, description]]) => {
                      return { value, category, title, description, footer: value === current ? "Active" : "" }
                    }),
                  ],
                })
                if (!mode || mode === current) return
                const active = await client.mode({ sessionID, mode }, location)
                ctx.ui.toast.show({ title: "Permission mode", message: String(active), sessionID })
              } catch (error) {
                ctx.ui.toast.show({ title: "Permission mode unavailable", message: String(error), variant: "error" })
              }
            },
          },
        ],
      }
    })
    const prefix = `[${ID}] `
    return ctx.data.on("permission.asked", ({ data }) => {
      if (!data.message?.startsWith(prefix)) return
      ctx.ui.toast.show({
        title: ID,
        message: data.message.slice(prefix.length),
        sessionID: data.sessionID,
        variant: "warning",
      })
    })
  },
} satisfies Plugin.Definition
