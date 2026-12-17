# Secure Code Review — OAuth Callback Open Redirect

## 1. Executive Summary

A manual secure code review of a Flask-based OAuth client identified an open redirect in its post-authentication callback. The application accepted an unvalidated query parameter as the redirect destination. Dynamic testing using Burp Suite confirmed that a valid OAuth callback could redirect the browser to an unintended origin.

The issue was remediated by removing the user-controlled destination and redirecting exclusively to the dashboard. Retesting confirmed that the original test input no longer influenced the destination.

| Finding | Details |
| --- | --- |
| Vulnerability | Open Redirect |
| Classification | CWE-601 |
| Affected endpoint | `GET /auth/callback` |
| Affected file | `auth/routes.py` (original line 33) |
| Affected parameter | `next` |
| Status | Remediated and security-retested in the local lab |
| Assessment date | 17 December 2026 |
| Tools | Python, Flask, Burp Suite |

## 2. Scope and Test Environment

The source code was adapted from a [CodeReviewLab](https://codereviewlab.com/) exercise for controlled local testing. A simplified mock OAuth provider was added to simulate authorization code issuance and token exchange. No real identity provider, production system or user credentials were used.

| Component | Local address |
| --- | --- |
| PennyPort Flask application | `http://127.0.0.1:8000` |
| Mock OAuth provider | `http://127.0.0.1:8001` |
| Controlled unintended destination | `http://127.0.0.1:8001/external-demo` |

The review focused on post-authentication redirect handling, rather than the complete security of the OAuth implementation. Local HTTP settings and simulated credentials were used for testing only.

## 3. Secure Code Review

### 3.1 Application flow

The login handler generates OAuth state, stores it in the session and constructs an authorization request using configured provider settings.

![OAuth login handler and authorization request construction](images/oauth-login.jpeg)

*Figure 1 — Login handler and configured OAuth callback URL.*

Following authorization, the callback compares the supplied state with the session value, exchanges the authorization code for an access token, stores it in the session and redirects the browser.

### 3.2 Vulnerable implementation

```python
return redirect(request.args.get("next", "/dashboard"))
```

![Vulnerable callback function](images/vulnerable-code.png)

*Figure 2 — The callback passes untrusted input directly to the redirect function.*

The source-to-sink analysis identifies the following:

- **Source:** `request.args.get("next", "/dashboard")` reads a query parameter controlled by the HTTP client.
- **Sink:** Flask's `redirect()` generates a redirect response.
- **Missing control:** No restriction is applied to the destination before it reaches the sink.

The OAuth state check is separate from destination validation. Although it checks a value associated with the authentication flow, it does not establish that the supplied redirect destination is trusted. The login handler also does not explicitly initialize or preserve a legitimate `next` value.

## 4. Dynamic Validation

The application was started locally and a valid authorization flow was initiated using the mock provider. The callback request was intercepted in Burp Suite before it reached the application. The existing authorization code and state were preserved, and a `next` parameter containing the controlled test destination was added.

Relevant request and response (session values omitted):

```http
GET /auth/callback?code=REDACTED&state=REDACTED&next=http://127.0.0.1:8001/external-demo HTTP/1.1
Host: 127.0.0.1:8000
```

```http
HTTP/1.1 302 FOUND
Location: http://127.0.0.1:8001/external-demo
```

![Edited callback request and unintended HTTP redirect](images/vulnerable-request-response.png)

*Figure 3 — The response Location header reflects the supplied destination.*

![Browser displaying unintended redirect destination](images/unintended-redirect.jpeg)

*Figure 4 — The browser navigates to a different local origin on port 8001.*

### Security impact and limitations

The test confirms that the callback accepts an arbitrary redirect destination after a successful simulated authorization code exchange. In a real deployment, an attacker able to influence a victim's callback destination could potentially abuse the application's trusted origin to facilitate phishing or redirect users into an unintended workflow.

This controlled test modified the tester's own valid callback. It did not establish a delivery mechanism for modifying another user's callback, demonstrate token theft or bypass authentication. The two local services also use the same hostname with different ports; the test demonstrates cross-origin navigation, not isolation between different cookie domains. Production exploitability and severity depend on the surrounding OAuth flow and attacker control of the destination.

## 5. Remediation

### 5.1 Implemented fix: remove unnecessary user input

The current lab only requires navigation to the dashboard after login. The vulnerable redirect was replaced with a fixed, application-controlled destination.

```diff
- return redirect(request.args.get("next", "/dashboard"))
+ return redirect("/dashboard")
```

This removes the untrusted data flow entirely, reduces the attack surface and avoids introducing unnecessary URL validation complexity.

### 5.2 Alternative: explicit destination allowlist

If flexible post-login navigation is a genuine requirement, an exact allowlist of approved application paths can preserve the functionality while preventing arbitrary destinations.

```python
allowed_paths = {"/dashboard", "/profile", "/settings"}
next_url = request.args.get("next", "/dashboard")

if next_url not in allowed_paths:
    next_url = "/dashboard"

return redirect(next_url)
```

The example paths must be replaced with actual approved routes. Each destination must still enforce its own access controls. Where an intended destination is captured before authentication, it should be validated and associated with the original authentication session. This alternative is a recommendation, not the implemented or tested fix.

## 6. Security Retesting

The original test input was repeated after the fix using a fresh authorization code and state.

```http
HTTP/1.1 302 FOUND
Location: /dashboard
```

![Post-remediation callback request and dashboard redirect](images/remediation-retest.png)

*Figure 5 — The same unintended destination is supplied, but the server returns the fixed dashboard path.*

| Test case | Before remediation | After remediation | Result |
| --- | --- | --- | --- |
| Valid callback with unintended `next` value | Redirect to port 8001 | Redirect to `/dashboard` | Pass |
| Expected post-login redirect target | User input can override default | Fixed dashboard path | Pass at response level |

The retest verifies that the previous input no longer controls the response's redirect destination. A separate screenshot of the rendered dashboard or an unmodified login regression test was not included in the supplied evidence.

## 7. Conclusion

The review demonstrated how a functionally valid OAuth workflow can still introduce a security weakness by trusting user-controlled input. Manual source-to-sink analysis identified the underlying cause, dynamic testing confirmed the behavior, and removal of the unnecessary parameter resolved the demonstrated issue.
