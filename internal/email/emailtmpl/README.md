# BrewMDM transactional email

One 600px shell, six content templates. Table-based, inline-styled, image-free,
readable with CSS stripped. `Email templates.dc.html` renders all six with
sample data and documents the slot rules.

```
layout.gohtml          the shell: preheader, wordmark, eyebrow, title,
                       {{block "content"}}, footer. Also defines "facts".
<name>.gohtml          one {{define "content"}} per email
text/<name>.gotxt      the plain-text body, same data
preview/<name>.html    rendered with sample data (design reference, not shipped)
render.go              Render(name, data) -> (html, text, error) + expiry formatting
```

## The six

| Template | Subject | Sender |
| --- | --- | --- |
| `sign-in` | Sign in to BrewMDM | none: emailed sign-in links were removed |
| `invitation` | Your BrewMDM invitation | none: invitations were removed |
| `authenticator-reset` | Reset your BrewMDM authenticator | none: passkey recovery was removed |
| `security-alert` | *(per event)* | none yet — generic shell |
| `quota-warning` | *(per threshold)* | none yet — operator |
| `delivery-failure` | *(per delivery)* | none yet — operator |

`security-alert` is the shell for anything that reports a fact rather than asks
for an action: it takes `Summary`, `Facts` and `SafetyNote` and needs no new
markup. Reach for it before writing a seventh template.

## Organisation and support contact

`Common.Contact` carries the organisation name and employee support contact an
Owner set in Settings. The shell shows the fields that are set below the card,
and `text/contact.gotxt` does the same at the end of the plain-text body; a
zero value renders nothing. Mail addressed to a person (sign-in, invitation,
authenticator reset and scheduled report) sets it, through each sender's
`WithContact`. It never changes the sender or a reply address.

## Rules

- **Every email carries a safety note.** Above the hairline rule, 13px faint,
  saying what has *not* happened and what to do if this was not you. It is not
  optional on any of the six.
- **One action per email.** A Jade button or a mono code block, never both
  competing for the same decision.
- **State is a tinted pill, the accent is a solid fill.** Jade is the accent
  and also success, so they are told apart by treatment, never by hue.
- **No images, no web fonts, no JavaScript.** There is nothing to host and
  nothing that survives. Type and coloured cells carry the design.
- **No unsubscribe link.** All six are transactional. The footer says so.
- **Dark mode** is a `prefers-color-scheme` block over class hooks
  (`.card`, `.inset`, `.t-ink`, `.t-faint`, `.link`, `.pill-*`). Any element
  whose background flips must also carry its foreground hook, or its text
  strands on the dark fill. Clients that drop the `<style>` block keep the
  light inline styles and are correct.

## Wiring it up

Move the package to `internal/email/emailtmpl/` (or fold it into
`internal/email`) and replace the concatenated HTML in each sender.

```go
data := invitationData{
    Common: emailtmpl.Common{
        Preheader:    "You have been invited as " + role + ". The code below is used once.",
        Title:        "You have been invited to BrewMDM",
        PublicOrigin: publicOrigin,
    },
    Role: role,
    Code: plainPresentation,
}
data.SetExpiry(delivery.ExpiresAt, time.Now())

htmlBody, text, err := emailtmpl.Render("invitation", data)
if err != nil {
    return email.Message{}, ErrUnavailable
}
```

`html/template` escapes every field in its own context, so the
`html.EscapeString` calls in `invitationMessage`, `magicLinkMessage` and
`recoveryEmailMessage` come out.

### Expiry

Both fields are required by the shell and both come from one instant, via
`SetExpiry`. The source already has the instant in both senders:

| Sender | Where the expiry is |
| --- | --- |
| `invitation` | `Delivery.ExpiresAt` — already formatted RFC3339 into the body |
| `recovery` | `ClaimRecoveryDeliveryRow.ExpiresAt` — validated in `openClaim`, not carried onto `recoveryDelivery`; add the field |

`recoveryDelivery` is the only one that needs a new field.

### Subjects

Subjects stay at the call sites; the templates carry a `{{/* Subject: … */}}`
comment recording the current one so the two do not drift.
