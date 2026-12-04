import type { ComponentProps } from "@solidjs/web"
import { createContext, omit, useContext } from "solid-js"

import { cn } from "~/lib/utils"

// Outrider edits to the generated part (HRW 2.4): it is the reference dashboard's
// table. Heads are the mini step in the muted foreground on the page's
// ground, cells the data step, with a --border rule under the head and
// between rows (HRW 3.5, 5.5). A cell no longer defaults to nowrap, since only
// short columns may be (HRW 5.4), so a page sets it per column. Below md the
// head row is hidden and a row takes one of two forms (HRW 5.3), set by the
// table's sheet prop:
//  - On a card, the default, cells are padded 12px across, 20px from xl, and
//    the head's outer corners take the card radius, so the card needs no clip
//    (HRW 8.1). Below md each row is a card of its own, a one-column grid a
//    page may widen with max-md:grid-cols-2, each cell its data-label above
//    its value in the sans face. A table in a card at md and up hands the rows
//    the surface with max-md:contents on that card.
//  - On a sheet, cells are padded 12px across at every width, the one inset a
//    sheet's rows share (HRW 5.1). Below md each row stays a ruled row: the
//    first cell, the record's name, on a line of its own, then the rest in a
//    wrapping line, each cell that has a data-label showing it before its
//    value. A page gives a data-label only to a value no chip names.

// Whether the table is on a sheet rather than a card, which its rows and
// cells read.
const OnSheet = createContext(false)

type TableProps = ComponentProps<"table"> & { sheet?: boolean }

const Table = (props: TableProps) => {
  const others = omit(props, "class", "sheet")
  return (
    <OnSheet value={props.sheet === true}>
      <div class="relative w-full md:overflow-x-auto" data-slot="table-container">
        <table
          data-slot="table"
          {...others}
          class={cn("w-full caption-bottom text-data max-md:block", props.class)}
        />
      </div>
    </OnSheet>
  )
}

const TableHeader = (props: ComponentProps<"thead">) => (
  <thead
    data-slot="table-header"
    {...props}
    class={cn("[&_tr]:border-b max-md:hidden", props.class)}
  />
)

const TableBody = (props: ComponentProps<"tbody">) => {
  const sheet = useContext(OnSheet)
  return (
    <tbody
      data-slot="table-body"
      {...props}
      class={cn(
        sheet
          ? "[&_tr:last-child]:border-b-0 max-md:flex max-md:flex-col"
          : "md:[&_tr:last-child]:border-b-0 max-md:flex max-md:flex-col max-md:gap-2.5",
        props.class,
      )}
    />
  )
}

const TableFooter = (props: ComponentProps<"tfoot">) => (
  <tfoot
    data-slot="table-footer"
    {...props}
    class={cn("border-t bg-muted/50 font-medium [&>tr]:last:border-b-0", props.class)}
  />
)

const TableRow = (props: ComponentProps<"tr">) => {
  const sheet = useContext(OnSheet)
  return (
    <tr
      data-slot="table-row"
      {...props}
      class={cn(
        "data-[state=selected]:bg-muted",
        sheet
          ? "border-b max-md:flex max-md:flex-wrap max-md:items-center max-md:gap-x-4 max-md:gap-y-2 max-md:px-3 max-md:py-3"
          : "md:border-b max-md:grid max-md:gap-x-4 max-md:gap-y-3 max-md:rounded-card max-md:border max-md:bg-card max-md:p-4 max-md:shadow-xs",
        props.class,
      )}
    />
  )
}

const TableHead = (props: ComponentProps<"th">) => {
  const sheet = useContext(OnSheet)
  return (
    <th
      data-slot="table-head"
      {...props}
      class={cn(
        "bg-background px-3 py-3 text-left align-middle text-mini font-medium whitespace-nowrap text-muted-foreground [&:has([role=checkbox])]:pr-0",
        !sheet && "first:rounded-tl-card last:rounded-tr-card xl:px-5",
        props.class,
      )}
    />
  )
}

const TableCell = (props: ComponentProps<"td">) => {
  const sheet = useContext(OnSheet)
  return (
    <td
      data-slot="table-cell"
      {...props}
      class={cn(
        "px-3 py-3.5 align-middle [&:has([role=checkbox])]:pr-0 max-md:p-0 max-md:before:font-sans max-md:before:text-muted-foreground",
        sheet
          ? "max-md:block max-md:first:basis-full max-md:data-label:before:mr-1.5 max-md:data-label:before:content-[attr(data-label)]"
          : "xl:px-5 xl:py-4 max-md:flex max-md:flex-col max-md:items-start max-md:gap-0.5 max-md:before:text-mini max-md:before:font-medium max-md:before:content-[attr(data-label)]",
        props.class,
      )}
    />
  )
}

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
