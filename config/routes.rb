# frozen_string_literal: true

post 'paymos/webhook', to: 'paymos_webhooks#receive', as: 'paymos_webhook'
post 'projects/:project_id/paymos/invoices', to: 'paymos_invoices#create', as: 'project_paymos_invoices'
