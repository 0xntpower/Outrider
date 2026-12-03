import { Plus } from "@lucide/solid"
import { useQuery } from "@tanstack/solid-query"
import { For, Match, Repeat, Switch } from "solid-js"
import { listSites, sitesKey } from "~/api/sites"
import { buttonVariants } from "~/components/primitives/button"
import { Card } from "~/components/primitives/card"
import { Skeleton } from "~/components/primitives/skeleton"
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "~/components/primitives/table"
import { LoadError } from "~/components/ui/load-error"
import { EmptyState, PageHeader } from "~/components/ui/page"
import { Time } from "~/components/ui/time"

/** The start page: every saved site, and the way to add one. */
export function SitesList() {
  const sites = useQuery(() => ({ queryKey: sitesKey, queryFn: listSites }))
  return (
    <>
      <PageHeader
        title="Sites"
        description="A site is a name and the URLs a scan starts from. Scans reach only the hosts of those URLs."
        actions={
          <a href="/sites/new" class={buttonVariants()}>
            <Plus aria-hidden="true" />
            Add site
          </a>
        }
      />
      <Switch>
        <Match when={sites.isPending}>
          <Card role="status" aria-label="Loading sites" class="gap-4 px-6">
            <Repeat count={3}>
              {() => (
                <div class="flex gap-6">
                  <Skeleton class="h-5 w-32" />
                  <Skeleton class="h-5 flex-1" />
                  <Skeleton class="h-5 w-24" />
                </div>
              )}
            </Repeat>
          </Card>
        </Match>
        <Match when={sites.isLoadingError}>
          <LoadError title="Sites could not be loaded" query={sites} />
        </Match>
        {/* A failed background refetch keeps the sites the query holds. */}
        <Match when={(sites.isSuccess || sites.isRefetchError) && sites.data.length === 0}>
          <EmptyState>No sites saved. Add a site to scan it.</EmptyState>
        </Match>
        {/* A table on a card from md, and below md a card per site. */}
        <Match when={sites.isSuccess || sites.isRefetchError}>
          <Card class="gap-0 py-0 max-md:contents">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Name</TableHead>
                  <TableHead>Hosts</TableHead>
                  <TableHead>Added</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                <For each={sites.data} keyed={(site) => site.id}>
                  {(site) => (
                    <TableRow>
                      {/* wrap-anywhere, not wrap-break-word: a column grows to
                          its min-content, and only anywhere lets a host or
                          name without a break point lower it. */}
                      <TableCell data-label="Name" class="min-w-40 wrap-anywhere">
                        <a
                          href={`/sites/${site().id}`}
                          class="font-medium text-foreground underline-offset-4 hover:underline"
                        >
                          {site().name}
                        </a>
                      </TableCell>
                      <TableCell
                        data-label="Hosts"
                        class="font-mono wrap-anywhere text-muted-foreground"
                      >
                        {site().hosts.join(", ")}
                      </TableCell>
                      <TableCell
                        data-label="Added"
                        class="whitespace-nowrap text-muted-foreground tabular-nums"
                      >
                        <Time value={site().created_at} />
                      </TableCell>
                    </TableRow>
                  )}
                </For>
              </TableBody>
            </Table>
          </Card>
        </Match>
      </Switch>
    </>
  )
}
