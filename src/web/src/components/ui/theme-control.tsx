import { Monitor, Moon, Sun } from "@lucide/solid"
import { RadioGroup, RadioGroupSegment } from "~/components/primitives/radio-group"
import { isTheme, readTheme, setTheme } from "~/theme"

/** The System, Light and Dark choice, one radio group in the chrome that
 *  remembers the choice for this browser (HRW 4.3, 6.5). */
export function ThemeControl() {
  return (
    <RadioGroup
      aria-label="Theme"
      defaultValue={readTheme()}
      onValueChange={(theme) => {
        if (isTheme(theme)) setTheme(theme)
      }}
      class="inline-flex w-auto gap-0.5 rounded-md border bg-muted p-0.5"
    >
      {/* Below sm the labels are for screen readers only, so the header fits
          the name, the version and this control on one line. */}
      <RadioGroupSegment value="system">
        <Monitor aria-hidden="true" />
        <span class="max-sm:sr-only">System</span>
      </RadioGroupSegment>
      <RadioGroupSegment value="light">
        <Sun aria-hidden="true" />
        <span class="max-sm:sr-only">Light</span>
      </RadioGroupSegment>
      <RadioGroupSegment value="dark">
        <Moon aria-hidden="true" />
        <span class="max-sm:sr-only">Dark</span>
      </RadioGroupSegment>
    </RadioGroup>
  )
}
