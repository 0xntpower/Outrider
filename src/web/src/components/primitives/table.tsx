import type { ComponentProps } from "@solidjs/web"

import { cn } from "~/lib/utils"

// Outrider edits to the generated part (HRW 2.4): it is the reference dashboard's
// table. Heads are the mini step in the muted foreground on the page's
// ground, cells the data step, both padded 12px across, 20px from xl, with a
// --border rule under the head and between rows (HRW 3.5, 5.5). The head's
// outer corners take the card radius, so a table in a card needs no clip
// (HRW 8.1). A cell no longer defaults to nowrap, since only short columns
// may be (HRW 5.4), so a page sets it per column. Below md each row is a
// card of its own (HRW 5.3): the head row is hidden, each row is a one-column
// grid, which a page may widen with max-md:grid-cols-2 for short values, and
// each cell shows its data-label above its value in the sans face. A table
// that sits in a card at md and up hands the rows the surface with
// max-md:contents on that card.

type TableProps = ComponentProps<"table">

const Table = (props: TableProps) => (
  <div class="relative w-full md:overflow-x-auto" data-slot="table-container">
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
    class={cn(
      "md:[&_tr:last-child]:border-b-0 max-md:flex max-md:flex-col max-md:gap-2.5",
      props.class,
    )}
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
      "md:border-b data-[state=selected]:bg-muted max-md:grid max-md:gap-x-4 max-md:gap-y-3 max-md:rounded-card max-md:border max-md:bg-card max-md:p-4 max-md:shadow-xs",
      props.class,
    )}
  />
)

const TableHead = (props: ComponentProps<"th">) => (
  <th
    data-slot="table-head"
    {...props}
    class={cn(
      "bg-background px-3 py-3 text-left align-middle text-mini font-medium whitespace-nowrap text-muted-foreground first:rounded-tl-card last:rounded-tr-card xl:px-5 [&:has([role=checkbox])]:pr-0",
      props.class,
    )}
  />
)

const TableCell = (props: ComponentProps<"td">) => (
  <td
    data-slot="table-cell"
    {...props}
    class={cn(
      "px-3 py-3.5 align-middle xl:px-5 xl:py-4 [&:has([role=checkbox])]:pr-0 max-md:flex max-md:flex-col max-md:items-start max-md:gap-0.5 max-md:p-0 max-md:before:font-sans max-md:before:text-mini max-md:before:font-medium max-md:before:text-muted-foreground max-md:before:content-[attr(data-label)]",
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
