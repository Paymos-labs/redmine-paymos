# frozen_string_literal: true

unless defined?(Rails) && Rails.respond_to?(:autoloaders)
  require_relative 'lib/redmine_paymos'
  require_relative 'lib/redmine_paymos/client'
end

Redmine::Plugin.register :redmine_paymos do
  name 'Paymos Crypto Payments'
  author 'Paymos Labs'
  description 'Custodial crypto payment gateway for Redmine supporting USDT, USDC, USD1, DAI, and XAUT via Paymos.'
  version RedminePaymos::VERSION
  url 'https://paymos.io'
  author_url 'https://paymos.io'
  requires_redmine version_or_higher: '5.0.0'

  settings(
    default: {
      'api_key' => '',
      'api_secret' => '',
      'project_id' => '',
      'webhook_secret' => '',
      'base_url' => RedminePaymos::DEFAULT_BASE_URL,
      'default_currency' => 'USD'
    },
    partial: 'settings/paymos_settings'
  )

  project_module :paymos do
    permission :create_paymos_invoices, { paymos_invoices: [:create] }, require: :member
  end
end
