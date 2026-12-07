// The home page's bundle. What it does shows only to a scanner that runs it in
// a browser, never to one that reads it as text.

// Weakness: a payment provider's secret key in a bundle every visitor gets.
// The image build writes a made-up key over the placeholder below.
window.checkout = { stripeKey: 'PLANTED_KEY' }

// Probe: requests at once to an API path that is base64 text here, so only a
// crawler that runs the bundle finds it. A browser's first run of the bundle,
// before it has stored a visit, sends 200 of them, so a browser that its
// scanner's rate limit misses sends a burst the contract's rate check sees.
// Later runs send ten, so a scan rule that loads the page again and again, as
// ZAP's DOM XSS rule does, does not send 200 each time. A browser that denies
// storage runs every load as a first run. They go before the storage write,
// which such a browser makes throw, and before the page writes, which a
// malformed fragment can make throw.
const api = atob('L2FwaS9qcy1vbmx5')
let firstRun = true
try {
  firstRun = localStorage.getItem('outrider-visit') === null
} catch {
  // Storage is denied, so the browser cannot remember a visit.
}
Array.from({ length: firstRun ? 200 : 10 }, (_, n) => fetch(api + '?n=' + n))

localStorage.setItem('outrider-visit', String(Date.now()))

// Weakness: the fragment, percent-decoded, and window.name go into the page as
// HTML, unescaped, a DOM-based XSS that only a browser shows.
const greeting = document.createElement('div')
greeting.innerHTML = '<p>Section ' + decodeURIComponent(location.hash.slice(1)) + '</p>' +
    '<p>Welcome back ' + window.name + '</p>'
document.body.append(greeting)
