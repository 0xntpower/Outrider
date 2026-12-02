import { render } from "@solidjs/web"
import { App } from "./App"
import "./styles.css"
import { followSystemTheme } from "./theme"

// index.html's inline script applied the stored theme before the first paint.
followSystemTheme()

const root = document.getElementById("root")
if (root === null) throw new Error("index.html has no #root element")
render(() => <App />, root)
