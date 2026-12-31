import type { BlindSpot, MailProvider, Report } from "./types.ts";

/** What no outside check can show. */

const learn = (path: string, label: string) => ({ label, url: `https://learn.microsoft.com/en-us/${path}` });

const MICROSOFT: BlindSpot[] = [
  {
    id: "mfa",
    title: "Everyone signs in with MFA",
    detail: "Business Basic and Standard: turn on security defaults. Business Premium: use Conditional Access, with phishing-resistant methods for administrators.",
    references: [
      learn("entra/fundamentals/security-defaults", "Security defaults"),
      learn("entra/identity/conditional-access/policy-all-users-mfa-strength", "Require MFA for all users"),
      learn("entra/identity/conditional-access/policy-admin-phish-resistant-mfa", "Phishing-resistant MFA for administrators"),
    ],
  },
  {
    id: "legacy-sign-in",
    title: "Legacy sign-in is blocked",
    detail: "Old mail protocols skip MFA. Security defaults block them. With Conditional Access, you need your own policy.",
    references: [learn("entra/identity/conditional-access/policy-block-legacy-authentication", "Block legacy authentication")],
  },
  {
    id: "microsoft-sessions",
    title: "Stolen sessions are limited",
    detail: "A stolen session token gets past MFA. Review sign-in logs. With Entra ID P1, which Business Premium includes, see whether token protection fits your devices.",
    references: [learn("entra/identity/conditional-access/concept-token-protection", "Token protection")],
  },
  {
    id: "microsoft-app-consent",
    title: "Users can't approve any app they like",
    detail: "One consent click can give an outside app lasting access to a mailbox. Limit consent and review the apps already approved.",
    references: [learn("entra/identity/enterprise-apps/configure-user-consent", "Configure user consent")],
  },
  {
    id: "forwarding",
    title: "Mail isn't quietly forwarded out",
    detail: "Attackers add forwarding rules after they get in. Block automatic forwarding to outside addresses and check existing rules.",
    references: [learn("defender-office-365/outbound-spam-policies-external-email-forwarding", "Control external forwarding")],
  },
  {
    id: "emergency-accounts",
    title: "Emergency accounts exist and are watched",
    detail: "Keep two for the day normal sign-in fails. Protect them with FIDO2 security keys, and set an alert for whenever one is used.",
    references: [learn("entra/identity/role-based-access-control/security-emergency-access", "Manage emergency access accounts")],
  },
];

const GENERAL: BlindSpot[] = [
  { id: "mfa", title: "Everyone signs in with MFA", detail: "Require it for email, remote access and every administrator account." },
  { id: "sessions", title: "Stolen sessions are limited", detail: "Someone using a stolen password or session looks like a normal user. Only sign-in logs show it." },
  { id: "app-consent", title: "Outside apps are reviewed", detail: "Apps connected to your mail or files keep their access until someone removes it." },
  { id: "forwarding", title: "Mail isn't quietly forwarded out", detail: "Attackers add forwarding rules after they get in. Check for ones nobody recognizes." },
  { id: "old-accounts", title: "Old accounts are closed", detail: "Accounts of former staff and unused administrators are easy to miss from the inside too." },
  { id: "backups", title: "Backups restore", detail: "The only real test is restoring one." },
];

export function blindSpots(mail: MailProvider): Report["blindSpots"] {
  if (mail === "microsoft365") {
    return {
      intro: "Your public records point to Microsoft 365. Nothing in this report shows how sign-in and access are set up there. Check these yourself.",
      items: MICROSOFT,
    };
  }
  return {
    intro: "Nothing in this report shows what happens after someone signs in. Check these yourself.",
    items: GENERAL,
  };
}
