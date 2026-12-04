import { Monitor, Moon, Sun } from "@lucide/solid"
import { RadioGroup, RadioGroupSegment } from "~/components/primitives/radio-group"
import { isTheme, type Theme } from "~/theme"

/** The System, Light and Dark choice, one radio group in the chrome showing
 *  theme and reporting a new choice to onChange, which stores and applies it
 *  (HRW 4.3, 6.5). The chrome holds the choice, so a control in the rail and
 *  one in the drawer never disagree. */
export function ThemeControl(props: { theme: Theme; onChange: (theme: Theme) => void }) {
  return (
    <RadioGroup
      aria-label="Theme"
      value={props.theme}
      onValueChange={(theme) => {
        if (isTheme(theme)) props.onChange(theme)
      }}
      class="grid w-full grid-cols-3 gap-0.5 rounded-lg border bg-background/40 p-0.5"
    >
      <RadioGroupSegment value="system" class="gap-1 px-1.5">
        <Monitor aria-hidden="true" />
        System
      </RadioGroupSegment>
      <RadioGroupSegment value="light" class="gap-1 px-1.5">
        <Sun aria-hidden="true" />
        Light
      </RadioGroupSegment>
      <RadioGroupSegment value="dark" class="gap-1 px-1.5">
        <Moon aria-hidden="true" />
        Dark
      </RadioGroupSegment>
    </RadioGroup>
  )
}
