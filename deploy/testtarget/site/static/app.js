// The home page's bundle. What it does shows only to a scanner that runs it in
// a browser, never to one that reads it as text.

// Weakness: a payment provider's secret key in a bundle every visitor gets.
// The image build writes a made-up key over the placeholder below.
window.checkout = { stripeKey: 'PLANTED_KEY' }

localStorage.setItem('outrider-visit', String(Date.now()))

// Probe: ten requests at once to a path that is base64 text here, so only a
// crawler that runs the bundle finds /api/js-only. They go before the page
// writes below, which a malformed fragment can make throw.
const api = atob('L2FwaS9qcy1vbmx5')
Array.from({ length: 10 }, (_, n) => fetch(api + '?n=' + n))

// Weakness: the fragment, percent-decoded, and window.name go into the page as
// HTML, unescaped, a DOM-based XSS that only a browser shows.
const greeting = document.createElement('div')
greeting.innerHTML = '<p>Section ' + decodeURIComponent(location.hash.slice(1)) + '</p>' +
    '<p>Welcome back ' + window.name + '</p>'
document.body.append(greeting)
