// The home page's bundle. What it does shows only to a scanner that runs it in
// a browser, never to one that reads it as text.

// Weakness: a payment provider's secret key in a bundle every visitor gets.
// The image build writes a made-up key over the placeholder below.
window.checkout = { stripeKey: 'PLANTED_KEY' }

// Probe: ten requests at once to an API path that is base64 text here, so only
// a crawler that runs the bundle finds it. They go before the storage write,
// which a browser that denies storage makes throw, and before the page writes,
// which a malformed fragment can make throw.
const api = atob('L2FwaS9qcy1vbmx5')
Array.from({ length: 10 }, (_, n) => fetch(api + '?n=' + n))

localStorage.setItem('outrider-visit', String(Date.now()))

// Weakness: the fragment, percent-decoded, and window.name go into the page as
// HTML, unescaped, a DOM-based XSS that only a browser shows.
const greeting = document.createElement('div')
greeting.innerHTML = '<p>Section ' + decodeURIComponent(location.hash.slice(1)) + '</p>' +
    '<p>Welcome back ' + window.name + '</p>'
document.body.append(greeting)
