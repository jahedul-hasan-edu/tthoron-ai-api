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

// PasswordChangedMessage tells an account's owner that its password was set or changed. account names it, e.g. "account".
func PasswordChangedMessage(to, account, id string) Message {
	what := "The password of your Tthoron AI " + account + " was just set or changed."
	const help = "If this wasn't you, choose \"Forgot password\" on the sign-in page now to set a new one."
	return Message{
		To:      to,
		Subject: "Your Tthoron AI " + account + " password was changed",
		Text:    what + "\n\n" + help + "\n",
		HTML: page(`<p style="margin:0 0 16px">` + what + `</p>
<p style="margin:0;color:#555">` + html.EscapeString(help) + `</p>`),
		IdempotencyKey: "pw-" + id,
	}
}

// AdminInviteMessage asks an admin to set up their sign-in to the console, the first time or after a reset. setupURL
// may be "".
func AdminInviteMessage(to, setupURL, id string) Message {
	const what = "You can now set up your sign-in to the Tthoron AI admin console. This invitation works for 7 days."
	const how = "Enter this email address there. We'll send you a code, then you choose a password and connect an authenticator app."
	const not = "If you weren't expecting this, tell the person who runs Tthoron AI."
	open := `Open the admin console and choose "First time here".`
	openHTML := html.EscapeString(open)
	if setupURL != "" {
		open = "Open " + setupURL
		openHTML = `Open <a href="` + html.EscapeString(setupURL) + `">` + html.EscapeString(setupURL) + `</a>`
	}
	return Message{
		To:      to,
		Subject: "Set up your Tthoron AI admin sign-in",
		Text:    what + "\n\n" + open + "\n\n" + how + "\n\n" + not + "\n",
		HTML: page(`<p style="margin:0 0 16px">` + what + `</p>
<p style="margin:0 0 16px">` + openHTML + `</p>
<p style="margin:0 0 16px">` + html.EscapeString(how) + `</p>
<p style="margin:0;color:#555">` + html.EscapeString(not) + `</p>`),
		IdempotencyKey: "invite-" + id,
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
