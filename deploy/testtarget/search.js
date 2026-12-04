// The search page's reflected value: the q argument, percent-decoded and never
// HTML-escaped. nginx's own $arg_q is the raw, still-encoded text, and scanners
// percent-encode their payloads, so reflecting $arg_q would show them nothing.
// njs decodes the values of r.args.
function q(r) {
    const value = r.args.q
    if (value === undefined) {
        return ''
    }
    return Array.isArray(value) ? value.join(',') : value
}

export default { q }
