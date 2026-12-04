import { type ClassValue, clsx } from "clsx"
import { extendTailwindMerge } from "tailwind-merge"

// tailwind-merge knows Tailwind's default sizes and radii only. Without the
// project's five type steps it reads text-data as a colour and drops it
// beside text-muted-foreground (HRW 2.7), and without the radius steps chip
// and card it keeps rounded-lg beside rounded-card (HRW 3.4).
const twMerge = extendTailwindMerge({
  extend: {
    theme: {
      radius: ["chip", "card"],
    },
    classGroups: {
      "font-size": [{ text: ["mini", "data", "prose", "title", "display"] }],
    },
  },
})

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs))
}
