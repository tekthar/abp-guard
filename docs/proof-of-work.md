# Proof of work on sign-up (0.17.0)

Guard can ask a sign-up to show it comes from a person without a third party: no CAPTCHA service, no account, no
tracking. The server hides a number and gives its hash with the salt it was hashed with, signed with the site's own key.
The visitor's browser finds the number (a second or so at the default difficulty) and sends the challenge back with it.
Guard checks the signature, the time, the hash, and that the answer wasn't given before, on any server.

The challenge has the shape [ALTCHA](https://altcha.org) uses (MIT), so its widget can solve it, or a page can solve it
with a few lines of its own (below).

## Turn it on

```json
{
  "Guard": {
    "ProofOfWork": { "SignUp": true }
  }
}
```

| Setting | Default | What it does |
| --- | --- | --- |
| `Guard:ProofOfWork:SignUp` | `false` | Sign-up asks it. Read on each request, so a change counts without a restart. |
| `Guard:ProofOfWork:MaxNumber` | `100000` | How many numbers the browser looks among: 1,000 to 10,000,000. Twice the number, about twice the time. |
| `Guard:ProofOfWork:Minutes` | `10` | How long a challenge may be answered: 1 to 60. |
| `Guard:ProofOfWork:KeyName` | `proof-of-work` | The site key it's signed with (see below). |
| `Guard:ProofOfWork:Provider` | `proof-of-work` | The name the page knows it by. |

A host that gives its own `ISignUpChallenges` asks that instead, whatever `SignUp` says. A host that wants Guard's proof
of work whatever the setting registers `ProofOfWorkSignUpChallenges` as its `ISignUpChallenges`.

## The page

`GET api/guard/signup/captcha` gives a fresh challenge each time, as an answer counts once. With nothing to ask it
answers 204 (no content):

```json
{
  "provider": "proof-of-work",
  "prompt": null,
  "scriptUrl": null,
  "siteKey": null,
  "data": "{\"algorithm\":\"SHA-256\",\"challenge\":\"…\",\"maxnumber\":100000,\"salt\":\"…?expires=1764633600\",\"signature\":\"…\"}"
}
```

The same shape serves a host's own provider. A question to answer comes in `prompt`. For a widget, the page loads
`scriptUrl` and gives it a container with the CSS class `provider` names (such as `cf-turnstile` or `h-captcha`) and
`data-sitekey` set to `siteKey`.

For the proof of work, the page looks for the number whose SHA-256 of `salt + number` (the number in decimal) is
`challenge`, from 0 to `maxnumber`. Then it sends, as `captcha` with the sign-up form, the base64 of:

```json
{ "algorithm": "SHA-256", "challenge": "…", "number": 4217, "salt": "…", "signature": "…" }
```

```js
async function solve(data) {
  const c = JSON.parse(data);
  const bytes = (s) => new TextEncoder().encode(s);
  for (let n = 0; n <= c.maxnumber; n++) {
    const hash = await crypto.subtle.digest("SHA-256", bytes(c.salt + n));
    const hex = [...new Uint8Array(hash)].map((b) => b.toString(16).padStart(2, "0")).join("");
    if (hex === c.challenge) {
      return btoa(JSON.stringify({ algorithm: c.algorithm, challenge: c.challenge, number: n, salt: c.salt, signature: c.signature }));
    }
  }
  return null;
}
```

Run it in a worker so the page stays responsive. A sign-up with no answer, a wrong one, a late one or one given before
is refused with "Answer the question that shows you're a person."

## The site's keys

The challenge is signed with a key every server reads alike: `IGuardSiteKeys`, by default the table `guard.site_keys`
(new in 0.17.0, migration `SiteKeys`). Each key there is 32 random bytes made by the first server that asks, protected
with Data Protection, so every server needs the same Data Protection key ring (`AddGuardKeyRing`, or your own). A host
that keeps such keys already gives its own `IGuardSiteKeys`, so a key it made before stays the one in use.

Answers already taken are counted through the site's limits (`IGuardRateLimits`, key `proof-of-work|<challenge>`),
kept as long as the challenge could be answered.
