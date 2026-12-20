# Outside-in security checks (Postman)

`dayonegreat-security.postman_collection.json` tests the live site from the outside, the way a stranger would. It sends only unsigned requests to public addresses: no key, token, cookie or account.

## What it checks

1. **Sign-in required.** Every protected route (each one openapi.json marks as needing a key, plus the site's own account, notice, feed, Engine and admin routes) refuses a request with no sign-in (401 or 403). The refusal says why and nothing else, and isn't cached.
2. **Reviewer functions.** The 9 isolated reviewer functions on Supabase refuse a plain GET (405) and answer with main's source digest (`x-source-digest`). They refuse a POST with no token and a body over 1 KB.
3. **Security headers.** Pages and API answers have a strict Content-Security-Policy, HSTS for at least a year, nosniff, frame protection and a safe Referrer-Policy. Private answers are `no-store`. Plain http:// is sent to https://.
4. **CORS.** No answer lets another website read it with credentials.
5. **Errors don't leak.** Bad input gets a 4xx with a plain message. Every error answer is checked for stack traces, SQL errors, connection strings and internal paths.
6. **Methods.** A method a route doesn't take gets 405, never 500.
7. **Oversized bodies.** A 64 KB body is refused.

It doesn't test rate limits, because that would mean flooding production.

## How it runs

`.github/workflows/security-outside.yml` runs it with Newman every hour, and on every pull request. `scripts/postman-vars.js` builds the variables (addresses and main's digests) from the repository, so nothing is copied by hand. On a pull request it only reports. On the hourly run a failure fails the run and posts once a day on the "JEVs alerts" issue.

To run it yourself:

```
node scripts/postman-vars.js > env.json
npx newman@6.2.3 run security/postman/dayonegreat-security.postman_collection.json -e env.json
```

## Optional: use it in Postman

You don't need Postman for any of this. If you'd like to see it there:

1. In Postman, choose **File → Import** and pick this file.
2. To have Postman run it on a timer too, open the collection and choose **Monitor**. Postman's free plan includes a small number of monitor runs each month.

In Postman, the digest checks fail until you set the `digest_dog-rt-...` variables. Copy them from the output of `node scripts/postman-vars.js`.
