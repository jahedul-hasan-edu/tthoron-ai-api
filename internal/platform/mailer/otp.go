package mailer

import (
	"fmt"
	"html"
	"time"
)

// OTPMessage builds the email with a code; kind names it, e.g. "sign-in". The code is in the subject so it shows
// in notifications.
func OTPMessage(to, kind, code string, ttl time.Duration, challengeID string) Message {
	expiry := fmt.Sprintf("It expires in %d minutes. If you didn't request it, you can ignore this email; nothing happens without the code.", int(ttl.Minutes()))
	const never = "Never share this code with anyone. Tthoron AI will never ask you for it."
	return Message{
		To:      to,
		Subject: fmt.Sprintf("%s is your Tthoron AI %s code", code, kind),
		Text:    fmt.Sprintf("Your Tthoron AI %s code is %s\n\n%s\n\n%s\n", kind, code, expiry, never),
		HTML: page(fmt.Sprintf(`<p style="margin:0 0 16px">Your Tthoron AI %s code:</p>
<p style="margin:0 0 16px;font-size:32px;font-weight:600;letter-spacing:6px;font-family:ui-monospace,Menlo,Consolas,monospace">%s</p>
<p style="margin:0 0 16px;color:#555">%s</p>
<p style="margin:0;color:#888;font-size:13px">%s</p>`, html.EscapeString(kind), html.EscapeString(code), expiry, never)),
		IdempotencyKey: "otp-" + challengeID,
	}
}

// PasswordChangedMessage tells an account's owner that its password was set or changed.
func PasswordChangedMessage(to, id string) Message {
	const what = "The password of your Tthoron AI account was just set or changed."
	const help = "If this wasn't you, choose \"Forgot password\" on the sign-in page now to set a new one."
	return Message{
		To:      to,
		Subject: "Your Tthoron AI password was changed",
		Text:    what + "\n\n" + help + "\n",
		HTML: page(`<p style="margin:0 0 16px">` + what + `</p>
<p style="margin:0;color:#555">` + html.EscapeString(help) + `</p>`),
		IdempotencyKey: "pw-" + id,
	}
}

func page(content string) string {
	return `<!doctype html>
<html><body style="margin:0;padding:24px;background:#f6f6f4;font-family:-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;color:#1a1a1a">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0"><tr><td align="center">
<table role="presentation" width="440" cellpadding="0" cellspacing="0" style="max-width:440px;background:#ffffff;border-radius:12px;padding:32px">
<tr><td style="font-size:15px;line-height:1.5">
` + content + `
</td></tr></table></td></tr></table>
</body></html>`
}
