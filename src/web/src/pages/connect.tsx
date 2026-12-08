import { Copy } from "@lucide/solid"
import { createSignal, Show } from "solid-js"
import { Alert, AlertDescription, AlertTitle } from "~/components/primitives/alert"
import { Card, CardContent } from "~/components/primitives/card"
import { Button } from "~/components/ui/button"
import { PageHeader, Section } from "~/components/ui/page"
import { PageTrail } from "~/components/ui/page-trail"

/**
 * The command that connects an agent to the MCP server at /mcp, for the
 * address this page was opened at, as the reference panel's connect page gives
 * it. The browser reached the dashboard there, so an agent on the same
 * machine reaches it there too.
 */
export function ConnectPage() {
  const command = `claude mcp add --transport http --scope user outrider ${window.location.origin}/mcp`
  const [copied, setCopied] = createSignal(false)
  const [refused, setRefused] = createSignal(false)
  // A browser without a clipboard, as on a plain-http address other than
  // loopback, throws here as one that refuses the write rejects, so both
  // end in the same message.
  const copy = async () => {
    setRefused(false)
    try {
      await navigator.clipboard.writeText(command)
      setCopied(true)
    } catch {
      setCopied(false)
      setRefused(true)
    }
  }
  return (
    <div class="mx-auto flex w-full max-w-3xl flex-col gap-6">
      <PageTrail crumbs={[{ label: "Connect an agent" }]} />
      <PageHeader
        title="Connect an agent"
        description="Your agent can do what this dashboard does except use sessions, and Outrider tells it to ask you before it starts an Attack scan."
      />
      <Section title="Claude Code">
        <Card class="max-sm:[--card-spacing:--spacing(4)]">
          <CardContent class="flex flex-wrap items-center gap-3">
            {/* select-all, so one click selects the whole command to copy
                by hand when the clipboard refuses. */}
            <code class="min-w-0 flex-1 font-mono text-data wrap-anywhere select-all">
              {command}
            </code>
            <Button
              variant="secondary"
              size="sm"
              aria-label={`${copied() ? "Copied" : "Copy"} the Claude Code command`}
              onClick={() => void copy()}
            >
              <Copy aria-hidden="true" />
              {copied() ? "Copied" : "Copy"}
            </Button>
          </CardContent>
        </Card>
        {/* A screen reader may not announce a focused button's new name, so
            the copy is announced here. */}
        <span role="status" class="sr-only">
          {copied() ? "Copied" : ""}
        </span>
        <p class="text-data text-muted-foreground">
          Run it once in a terminal on a machine that can open this page.
        </p>
        <Show when={refused()}>
          <Alert variant="bad">
            <AlertTitle>The browser refused the copy</AlertTitle>
            <AlertDescription>Select the command and copy it.</AlertDescription>
          </Alert>
        </Show>
      </Section>
    </div>
  )
}
