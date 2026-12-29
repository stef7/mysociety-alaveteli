##
# Lets a piece of software act for the user who approved it. Stops working while
# the user is banned or closed.
#
class OauthAccessToken < ApplicationRecord
  include Doorkeeper::Orm::ActiveRecord::Mixins::AccessToken

  belongs_to :user, foreign_key: :resource_owner_id, inverse_of: false

  def accessible?
    super && user.active?
  end
end
