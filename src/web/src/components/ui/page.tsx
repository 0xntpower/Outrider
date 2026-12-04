import type { JSX } from "@solidjs/web"
import { createUniqueId, type ParentProps, Show } from "solid-js"
import { Card } from "~/components/primitives/card"
import { cn } from "~/lib/utils"

// The blocks a page is composed of, after the reference dashboard's PageHeader,
// Section, EmptyState and DescriptionList. A table or list scanned under a
// section's heading sits on a sheet: a rule above it and no box (HRW 5.1).

type PageHeaderProps = {
  title: JSX.Element
  /** A line under the title saying what the page is for. */
  description?: JSX.Element
  /** A mark set beside the title, such as a scan's status chip. */
  status?: JSX.Element
  /** The page's actions, at most one of them primary (HRW 6.1). */
  actions?: JSX.Element
}

/** A page's title block: its title in the display step with any mark beside
 *  it and a description under it, and its actions to the right, or under it
 *  below sm. */
export function PageHeader(props: PageHeaderProps) {
  return (
    <header class="flex flex-col gap-4 sm:flex-row sm:items-start sm:justify-between sm:gap-6">
      <div class="flex min-w-0 flex-1 flex-col gap-2">
        <div class="flex flex-wrap items-center gap-x-3 gap-y-1">
          <h1 class="min-w-0 text-display font-semibold wrap-break-word">{props.title}</h1>
          {props.status}
        </div>
        <Show when={props.description}>
          <p class="max-w-2xl text-secondary-foreground">{props.description}</p>
        </Show>
      </div>
      <Show when={props.actions}>
        <div class="flex min-w-0 flex-wrap items-center gap-3 sm:shrink-0 sm:justify-end">
          {props.actions}
        </div>
      </Show>
    </header>
  )
}

/** A titled part of a page, named by its heading, with children under it. */
export function Section(
  props: ParentProps<{ title: string; actions?: JSX.Element; class?: string }>,
) {
  const headingId = createUniqueId()
  return (
    <section aria-labelledby={headingId} class={cn("flex flex-col gap-3", props.class)}>
      <div class="flex flex-wrap items-center justify-between gap-x-4 gap-y-2">
        <h2 id={headingId} class="text-title font-semibold">
          {props.title}
        </h2>
        {props.actions}
      </div>
      {props.children}
    </section>
  )
}

/** What a view would hold and how to put something there (HRW 7.2), on the
 *  surface its content takes once loaded, so nothing changes shape when data
 *  lands: under a sheet section a rule over the centred line, and with card,
 *  for a list that is a card, a card. */
export function EmptyState(props: ParentProps<{ card?: boolean }>) {
  return (
    <Show
      when={props.card}
      fallback={
        <p class="border-t px-3 py-10 text-center text-balance text-muted-foreground">
          {props.children}
        </p>
      }
    >
      <Card class="items-center px-6 py-10 text-center">
        <p class="max-w-md text-balance text-muted-foreground">{props.children}</p>
      </Card>
    </Show>
  )
}

/** Labelled values, each label beside its value from sm and above it below. */
export function Facts(props: ParentProps) {
  return (
    <dl class="grid grid-cols-1 gap-x-8 gap-y-1 sm:grid-cols-[max-content_minmax(0,1fr)] sm:gap-y-3">
      {props.children}
    </dl>
  )
}

/** One labelled value of Facts. class styles the value. */
export function Fact(props: ParentProps<{ label: string; class?: string }>) {
  return (
    <>
      <dt class="text-muted-foreground max-sm:not-first:mt-2">{props.label}</dt>
      <dd class={cn("min-w-0", props.class)}>{props.children}</dd>
    </>
  )
}
