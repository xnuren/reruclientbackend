import nodemailer from "nodemailer";

const { SMTP_HOST, SMTP_PORT, SMTP_USER, SMTP_PASS, SMTP_FROM } = process.env;

const transporter = SMTP_HOST
  ? nodemailer.createTransport({
      host: SMTP_HOST,
      port: Number(SMTP_PORT ?? 587),
      secure: Number(SMTP_PORT ?? 587) === 465,
      auth: SMTP_USER ? { user: SMTP_USER, pass: SMTP_PASS } : undefined,
    })
  : null;

const isProduction = process.env.NODE_ENV === "production";
const isDevelopment = process.env.NODE_ENV === "development";

if (isProduction && !transporter) {
  // Loud on purpose: without SMTP, no magic link can be delivered, and
  // working sign-in links must never end up in production logs.
  console.error(
    "[mailer] SMTP_HOST is not configured in production — magic links cannot be delivered",
  );
}

function escapeHtml(value) {
  return value
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

/**
 * Delivers the magic sign-in link email. When SMTP is unset the link is
 * printed ONLY in explicit development mode; in production (or any other
 * mode) this throws instead — a working sign-in link must never be
 * written to production logs. Callers treat delivery failure as
 * log-only (see bauth.js) so responses stay enumeration-resistant.
 */
export async function sendMagicLinkEmail(email, link, intent) {
  if (!transporter) {
    if (!isDevelopment) {
      throw new Error(
        "SMTP is not configured (SMTP_HOST unset) — refusing to log a sign-in link outside development",
      );
    }
    console.log(`[mailer:dev] Sign-in link for ${email}: ${link}`);
    return { delivered: false };
  }
  const heading =
    intent === "login" ? "Sign in to reru" : "Confirm your email for reru";
  const action = intent === "login" ? "Sign in" : "Confirm email";
  await transporter.sendMail({
    from: SMTP_FROM ?? "no-reply@reru.io",
    to: email,
    subject: `${heading} — your temporary sign-in link`,
    text: [
      `${heading}.`,
      "",
      `Continue authentication: ${link}`,
      "",
      "This link expires in 15 minutes and can be used once. If you did not request it, ignore this email.",
    ].join("\n"),
    html: [
      `<div style="font-family: -apple-system, 'Segoe UI', Roboto, sans-serif; color: #05070d; max-width: 480px; margin: 0 auto; padding: 40px 24px;">`,
      `<p style="font-size: 20px; font-weight: 600; margin: 0 0 12px;">${heading}</p>`,
      `<p style="font-size: 15px; line-height: 1.6; color: #3f4756; margin: 0 0 28px;">Click the button below to continue. This link expires in 15 minutes and can be used once.</p>`,
      `<a href="${escapeHtml(link)}" style="display: inline-block; background: #05070d; color: #ffffff; text-decoration: none; font-size: 15px; font-weight: 600; padding: 13px 28px;">${action}</a>`,
      `<p style="font-size: 13px; line-height: 1.6; color: #8a93a5; margin: 28px 0 0;">If the button doesn't work, copy this link into your browser:<br>${escapeHtml(link)}</p>`,
      `<p style="font-size: 13px; color: #8a93a5; margin: 16px 0 0;">If you did not request this, ignore this email.</p>`,
      `</div>`,
    ].join("\n"),
  });
  return { delivered: true };
}
