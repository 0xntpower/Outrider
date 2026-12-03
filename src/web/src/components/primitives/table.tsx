import type { ComponentProps } from "@solidjs/web"

import { cn } from "~/lib/utils"

// Outrider edits to the generated part (HRW 2.4): text sizes are the type
// steps, with table heads in mini muted (HRW 3.5, 5.5). A cell no longer
// defaults to nowrap, since only short columns may be (HRW 5.4), so a page
// sets it per column. Below md the table stacks into label and value rows
// (HRW 5.3): the header row is hidden, each row becomes a one-column grid,
// which a page may widen with max-md:grid-cols-2 for short values, and each
// cell shows its data-label above its value in the sans face.

type TableProps = ComponentProps<"table">

const Table = (props: TableProps) => (
  <div class="relative w-full overflow-x-auto" data-slot="table-container">
    <table
      data-slot="table"
      {...props}
      class={cn("w-full caption-bottom text-data max-md:block", props.class)}
    />
  </div>
)

const TableHeader = (props: ComponentProps<"thead">) => (
  <thead
    data-slot="table-header"
    {...props}
    class={cn("[&_tr]:border-b max-md:hidden", props.class)}
  />
)

const TableBody = (props: ComponentProps<"tbody">) => (
  <tbody
    data-slot="table-body"
    {...props}
    class={cn("[&_tr:last-child]:border-0 max-md:block", props.class)}
  />
)

const TableFooter = (props: ComponentProps<"tfoot">) => (
  <tfoot
    data-slot="table-footer"
    {...props}
    class={cn("border-t bg-muted/50 font-medium [&>tr]:last:border-b-0", props.class)}
  />
)

const TableRow = (props: ComponentProps<"tr">) => (
  <tr
    data-slot="table-row"
    {...props}
    class={cn(
      "border-b transition-colors hover:bg-muted/50 data-[state=selected]:bg-muted max-md:grid max-md:gap-x-4 max-md:py-2",
      props.class,
    )}
  />
)

const TableHead = (props: ComponentProps<"th">) => (
  <th
    data-slot="table-head"
    {...props}
    class={cn(
      "h-10 px-2 text-left align-middle text-mini font-medium whitespace-nowrap text-muted-foreground [&:has([role=checkbox])]:pr-0",
      props.class,
    )}
  />
)

const TableCell = (props: ComponentProps<"td">) => (
  <td
    data-slot="table-cell"
    {...props}
    class={cn(
      "p-2 align-middle [&:has([role=checkbox])]:pr-0 max-md:flex max-md:flex-col max-md:items-start max-md:gap-0.5 max-md:py-1 max-md:before:font-sans max-md:before:text-mini max-md:before:font-medium max-md:before:text-muted-foreground max-md:before:content-[attr(data-label)]",
      props.class,
    )}
  />
)

const TableCaption = (props: ComponentProps<"caption">) => (
  <caption
    data-slot="table-caption"
    {...props}
    class={cn("mt-4 text-data text-muted-foreground", props.class)}
  />
)

export {
  Table,
  TableBody,
  TableCaption,
  TableCell,
  TableFooter,
  TableHead,
  TableHeader,
  type TableProps,
  TableRow,
}
