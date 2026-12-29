##
# Lets people sign in to other software, such as AI tools, with their Alaveteli
# account. Off unless ENABLE_OAUTH is set.
#
Doorkeeper.configure do
  base_controller 'ApplicationController'
  access_token_class 'OauthAccessToken'

  resource_owner_authenticator { current_user || ask_to_login }

  default_scopes :read
  grant_flows %w[authorization_code]
  force_pkce
  use_refresh_token
  hash_token_secrets
  hash_application_secrets

  protocol = AlaveteliConfiguration.force_ssl ? 'https' : 'http'
  issuer "#{protocol}://#{AlaveteliConfiguration.domain}"

  # Software identifies itself with the URL of a document on its own site, so
  # nobody has to register it here.
  use_client_id_metadata_documents scopes: %w[read]

  # Software running on the user's own computer returns to an address there
  allow_http_loopback_redirect_uris true
end
