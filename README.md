# Paymos Crypto Payments for Redmine

Official [Paymos](https://paymos.io) custodial crypto payment gateway plugin (`redmine_paymos`) for **Redmine 5 and Redmine 6**.

Accept **4 stablecoins** (**USDT, USDC, USD1, DAI**) and **1 gold-backed asset** (**XAUT**) across **13 mainnet networks** for deposits (`TRC20`, `ERC20`, `BEP20`, `POLYGON`, `ARBITRUM`, `OPTIMISM`, `BASE`, `TON`, `AVAX`, `SOL`, `NEAR`, `PLASMA`, `SUI`) and **11 networks** for withdrawals (`NEAR` and `Sui` are deposit-only). Settled incoming transfers credit a unified merchant balance per asset in a double-entry ledger with no rolling reserves, no forced conversion, a standard **1.0%** incoming processing fee, and **0% Paymos withdrawal commission** (only the disclosed network route fee applies).

- Website: [paymos.io](https://paymos.io)
- Overview & Quickstart: [paymos.io/docs/overview](https://paymos.io/docs/overview)
- Server SDKs & Signing Specification: [paymos.io/docs/server-sdks](https://paymos.io/docs/server-sdks)
- Webhooks Reference: [paymos.io/docs/webhooks](https://paymos.io/docs/webhooks)

## Features

- **Zero external Ruby gems** — built purely on Ruby stdlib (`net/http`, `openssl`, `json`, `base64`, `digest`) with TLS peer verification (`OpenSSL::SSL::VERIFY_PEER`).
- **Single API base URL** — `https://api.paymos.io` serves both Sandbox (`pk_test_*`) and Production (`pk_live_*`) environments based on your API key.
- **Canonical HMAC-SHA256 request signing** — sends `X-Request-Timestamp` and `Authorization: HMAC-SHA256 {api_key}:{base64_signature}` with RFC 3986 sorted query encoding and empty body hash for body-less requests.
- **Strict webhook verification** — mounts `POST /paymos/webhook`, validates `X-Webhook-Signature` (`t={unix},v1={hex}`) with dual-`v1` secret rotation, constant-time digest comparison (`OpenSSL.fixed_length_secure_compare` with byte-loop fallback), and a 300-second replay window, then triggers Redmine's `:paymos_webhook_received` hook.
- **Authenticated project invoice endpoint** — mounts `POST /projects/:project_id/paymos/invoices` protected by Redmine project module `:paymos` and `:create_paymos_invoices` role permission, redirecting HTML requests to the hosted `payment_url` or returning JSON for API integrations.
- **Full invoice & refund lifecycle client** — `create_invoice`, `get_invoice`, `list_invoices`, `cancel_invoice`, `create_refund`, `verify_webhook`, and `sign_webhook`.

## Requirements

- Redmine **5.0+** or **6.x**
- Ruby **3.0+** (tested on Ruby 3.2 and 3.3 in CI)
- No additional Bundler gems required

## Installation

Clone the repository into your Redmine `plugins/` directory under the exact folder name `redmine_paymos`:

```bash
cd /path/to/redmine/plugins
git clone https://github.com/Paymos-labs/redmine-paymos.git redmine_paymos
```

Restart your Redmine application server (no database migrations are required).

## Configuration

1. Open **Administration → Plugins → Paymos Crypto Payments → Configure**.
2. Enter your credentials from the Paymos Merchant Dashboard:
   - **Payment API Key**: `pk_test_...` for Sandbox or `pk_live_...` for Production.
   - **Payment API Secret**: HMAC-SHA256 signing secret paired with your Payment API Key.
   - **Paymos Project ID**: Your `prj_...` project identifier.
   - **Webhook Signing Secret**: Your `whsec_...` webhook secret for `X-Webhook-Signature` verification.
   - **API Base URL**: Keep the default `https://api.paymos.io` (used for both Sandbox and Production).
   - **Default Invoice Currency**: Default currency code (for example `USD`).
3. In any Redmine project, open **Project Settings → Modules** and enable **Paymos Crypto Payments**.
4. In **Administration → Roles and permissions**, grant **Create Paymos payment invoices** (`:create_paymos_invoices`) to the appropriate member roles.
5. In the Paymos Merchant Dashboard, add your webhook endpoint URL:

```text
https://your-redmine.example/paymos/webhook
```

## Usage

### Create a hosted invoice from a Redmine project

Authenticated members with `:create_paymos_invoices` permission can `POST` to `/projects/:project_id/paymos/invoices` (or `/projects/:project_id/paymos/invoices.json` with Redmine API authentication):

```bash
curl -X POST "https://your-redmine.example/projects/client-billing/paymos/invoices.json" \
  -H "X-Redmine-API-Key: YOUR_REDMINE_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{
    "amount": "49.50",
    "currency": "USD",
    "external_order_id": "redmine-issue-1042"
  }'
```

For browser form submissions (`Accept: text/html`), Redmine validates that `payment_url` is an `https://` URL and redirects the user directly to the Paymos hosted checkout page.

### Use `RedminePaymos::Client` directly in Ruby

```ruby
client = RedminePaymos::Client.from_settings

# Create a fiat-denominated hosted invoice (POST /v1/invoices)
# Fiat invoices omit `network` so the payer chooses their preferred asset and network at checkout.
invoice = client.create_invoice(
  amount: '49.50',
  currency: 'USD',
  external_order_id: 'redmine-issue-1042',
  products: [
    {
      title: 'Support Retainer',
      description: 'Monthly Redmine engineering hours',
      quantity: 1,
      unit_amount: '49.50'
    }
  ]
)

# Or pre-select a network when pricing directly in a supported crypto asset (USDT, USDC, USD1, DAI, XAUT)
crypto_invoice = client.create_invoice(
  amount: '49.50',
  currency: 'USDT',
  network: 'TRC20',
  external_order_id: 'redmine-issue-1043'
)

# Fetch invoice state (GET /v1/invoices/{id})
status = client.get_invoice(invoice['invoice_id'])

# Cancel an unpaid invoice with a mandatory 1-500 character reason (POST /v1/invoices/{id}/cancel)
client.cancel_invoice(invoice['invoice_id'], reason: 'Client cancelled billing request')

# Create a server-calculated full or overpayment refund (POST /v1/refunds)
refund = client.create_refund(
  invoice_id: invoice['invoice_id'],
  mode: 'full',
  external_order_id: 'refund-redmine-issue-1042'
)
```

### Handle verified Paymos webhooks with a Redmine hook listener

`PaymosWebhooksController#receive` verifies `X-Webhook-Signature` against the raw POST body before parsing JSON, rejects invalid signatures or timestamps outside the 300-second replay window with HTTP `401` RFC 9457 Problem Details (`application/problem+json; charset=utf-8`), and dispatches the `:paymos_webhook_received` hook:

```ruby
class PaymosBillingHookListener < Redmine::Hook::Listener
  def paymos_webhook_received(context = {})
    event = context[:event]
    return unless %w[invoice.paid invoice.paid_over].include?(event['event_type'])

    invoice_id = event.dig('data', 'invoice_id')
    event_id = event['event_id']
    # Mark your Redmine issue or billing record paid idempotently using event_id
    Rails.logger.info("Paymos invoice #{invoice_id} settled (event #{event_id})")
  end
end
```

### Error Responses (RFC 9457)

All JSON error responses from `POST /paymos/webhook` and `POST /projects/:project_id/paymos/invoices.json` return canonical Paymos RFC 9457 Problem Details with `Content-Type: application/problem+json; charset=utf-8`, `X-Content-Type-Options: nosniff`, and `Cache-Control: no-store`. On `POST /paymos/webhook`, unconfigured secrets, expired timestamps, and invalid signatures return a uniform `401` `invalid_signature` response so configuration state cannot be probed. Raw exception messages, stack traces, and upstream payloads are never echoed in HTTP error responses:

```json
{
  "type": "https://paymos.io/docs/errors/codes#invalid_signature",
  "title": "Unauthorized",
  "status": 401,
  "detail": "Invalid webhook signature.",
  "code": "invalid_signature"
}
```

## Testing

Run the standalone Minitest unit and SDK conformance test suite (no external gems or Redmine boot required):

```bash
ruby test/unit/paymos_client_test.rb
```

## License

MIT — © 2026 Paymos Labs. See [LICENSE](LICENSE).
