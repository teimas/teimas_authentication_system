module TeimasAuthenticationSystem

  class Client
    require "jwt"
    require "teimas_authentication_system/keycloak/base"
    require "teimas_authentication_system/keycloak/config"
    require "teimas_authentication_system/keycloak/management_system"
    require "teimas_authentication_system/keycloak/user_attributes"
    require "teimas_authentication_system/keycloak/users"
    require "teimas_authentication_system/exceptions"
    require "teimas_authentication_system/session_info"
    require "teimas_authentication_system/user_info"

    #################################################################
    # CONSTRUCTOR
    #################################################################
    # @param [Hash<Symbol, Object>] config
    # @option config [String] :auth_server_url URL del servidor de keycloak
    # @option config [String] :client_id Id del client, el nombre de la aplicación como client en keycloak. Se obtiene de la cuenta a través del subdominio
    # @option config [String] :client_secret Secret del client. Se obtiene de la cuenta a través del subdominio
    # @option config [String] :realm Nombre del realm de keycloak. Se obtiene de la cuenta a través del subdominio
    # @return [TeimasAuthenticationSystem::Client] Cliente del sistema de autenticación con la configuración indicada
    def initialize(config = {})
      if config.present? && config[:auth_server_url].present? && config[:client_id] && config[:client_secret] && config[:realm]
        # Se configura el cliente con la configuración indicada
        @auth_server_url = config[:auth_server_url]
        @client_id = config[:client_id]
        @client_secret = config[:client_secret]
        @realm = config[:realm]
        # Se obtiene la configuración de OpenID de Keycloak en base a los parámetros de configuración indicados en el paso anterior
        @configuration = TeimasAuthenticationSystem::Client.configuration(@auth_server_url, @realm)
      else
        raise(TeimasAuthenticationSystemError, "Es necesario indicar los siguientes parámetros de configuración de keycloak(auth_server_url, client_id, client_secret, realm)")
      end
    end

    #################################################################
    # MÉTODOS DE CLASE
    #################################################################
    def self.configuration(auth_server_url, realm)
      @@configuration ||= {}
      @@configuration["#{realm}_#{auth_server_url}"] ||= TeimasAuthenticationSystem::Keycloak::Config.get_openid_configuration(
        auth_server_url,
        realm
      )
    end

    #################################################################
    # MÉTODOS DE INSTANCIA
    #################################################################

    # Devuelve la URL de login de Keycloak, indicando la dirección de respuesta y el tipo de respuesta que se
    # utilizará para la autenticación con OpenID
    def authentication_url(redirect_uri, login_hint = nil)
      begin
        TeimasAuthenticationSystem::Keycloak::Base.authentication_url(
          @configuration,
          @client_id,
          redirect_uri,
          'code',
          {
            :login_hint => login_hint
          })
      rescue StandardError => exception
        Rails.logger.error("TeimasAuthenticationSystem::Client.authentication_url possible keycloak configuration error (url, realm, etc.), exception:#{exception.class} (#{exception.message})")
        nil
      end
    end

    # Devuelve la URL de cambio de contraseña de keycloak
    def change_password_url(redirect_uri, login_hint = nil)
      begin
        TeimasAuthenticationSystem::Keycloak::Base.change_password_url(@configuration, @client_id, redirect_uri, 'code', {:login_hint => login_hint})
      rescue StandardError => exception
        Rails.logger.error("TeimasAuthenticationSystem::Client.change_password_url possible keycloak configuration error (url, realm, etc.), exception:#{exception.class} (#{exception.message})")
        nil
      end
    end

    # Crea el usuario en Keycloak o, si ya existe, lo añade al grupo asociado a la aplicación.
    # @param [String] :login Correo electrónico del usuario
    # @param [Hash<Symbol, Object>] user_data
    # @option user_data [String | null] :username Nombre del usuario en Keycloak
    # @option user_data [String] :email Email del usuario en keycloak
    # @option user_data [String] :password Contraseña del usuario en keycloak
    # @option user_data [Hash] :attributes Atributos custom de Keycloak (clave => valor o array de valores)
    # Nota: tanto username como email deben ser únicos para el usuario, y pueden usarse indistintamente
    # para autenticarse junto con la contraseña en Keycloak
    # @return [Hash | nil] Devuelve el usuario de Keycloak si el proceso ha finalizado correctamente
    def create_or_update_user!(login, user_data)
      user_data ||= {}
      attributes = TeimasAuthenticationSystem::Keycloak::UserAttributes.normalize(user_data[:attributes])

      management_payload = {
        username: login,
        email: user_data[:email],
        password: user_data[:password],
        attributes: attributes
      }.compact

      result = TeimasAuthenticationSystem::Keycloak::ManagementSystem.create_or_update_user!(
        @configuration,
        @auth_server_url,
        @realm,
        @client_id,
        @client_secret,
        management_payload
      )
      result
    rescue Exception => e
      raise e if e.is_a?(TeimasAuthenticationSystemError)

      Rails.logger.error("TeimasAuthenticationSystem::Client Error al crear crear/actualizar #{login}. exception:#{e.class} (#{e.message}) #{e.backtrace.join("\n")}")
      case e
      when RestClient::ExceptionWithResponse
        # Se conserva el código de estado HTTP y el cuerpo de la respuesta para que el llamante pueda distinguir un 409
        # (username o email ya en uso) de un 500 y reaccionar de forma distinta. El mensaje se mantiene igual para no
        # romper a quien lo compare.
        raise(KeycloakApiError.new("Error al crear usuario en TeimasID", e.http_code, e.response.try(:body)))
      else
        raise(TeimasAuthenticationSystemError, "Error al crear usuario en TeimasID")
      end
    end

    # Añade o sustituye atributos custom del usuario de Keycloak con ese id, sin tocar el resto. A diferencia de
    # create_or_update_user!, no busca por username ni por email ni crea usuarios: si el id no existe, falla.
    #
    # @param [String] user_id Id del usuario en Keycloak (uuid)
    # @param [Hash] attributes Atributos custom (clave => valor o array de valores)
    # @return [Hash] El usuario de Keycloak tal como se ha guardado
    def update_user_attributes!(user_id, attributes)
      TeimasAuthenticationSystem::Keycloak::ManagementSystem.update_user_attributes!(
        @configuration,
        @auth_server_url,
        @realm,
        @client_id,
        @client_secret,
        user_id,
        TeimasAuthenticationSystem::Keycloak::UserAttributes.normalize(attributes) || {}
      )
    rescue Exception => e
      raise e if e.is_a?(TeimasAuthenticationSystemError)

      Rails.logger.error("TeimasAuthenticationSystem::Client Error al actualizar los atributos de #{user_id}. exception:#{e.class} (#{e.message}) #{e.backtrace.join("\n")}")
      case e
      when RestClient::ExceptionWithResponse
        raise(KeycloakApiError.new("Error al actualizar los atributos del usuario en TeimasID", e.http_code, e.response.try(:body)))
      else
        raise(TeimasAuthenticationSystemError, "Error al actualizar los atributos del usuario en TeimasID")
      end
    end

    # Cambia el email del usuario de Keycloak con ese id (y su username, si era el email anterior). Para cuando la
    # aplicación cambia el email de un usuario que ya existe en Keycloak: sin esto Keycloak conserva el antiguo, que
    # sigue siendo el que vale para entrar y al que llegan sus correos.
    #
    # @param [String] user_id Id del usuario en Keycloak (uuid)
    # @param [String] email Email nuevo
    # @return [Hash] El usuario de Keycloak tal como se ha guardado
    # @raise [KeycloakApiError] con http_code 409 si el email ya lo tiene otro usuario
    def update_user_email!(user_id, email)
      raise(TeimasAuthenticationSystemError, "Es necesario indicar el usuario y el email") if user_id.blank? || email.blank?

      TeimasAuthenticationSystem::Keycloak::ManagementSystem.update_user_email!(
        @configuration,
        @auth_server_url,
        @realm,
        @client_id,
        @client_secret,
        user_id,
        email
      )
    rescue Exception => e
      raise e if e.is_a?(TeimasAuthenticationSystemError)

      Rails.logger.error("TeimasAuthenticationSystem::Client Error al cambiar el email de #{user_id}. exception:#{e.class} (#{e.message}) #{e.backtrace.join("\n")}")
      case e
      when RestClient::ExceptionWithResponse
        raise(KeycloakApiError.new("Error al cambiar el email del usuario en TeimasID", e.http_code, e.response.try(:body)))
      else
        raise(TeimasAuthenticationSystemError, "Error al cambiar el email del usuario en TeimasID")
      end
    end

    # Levanta el bloqueo que el brute force protector le haya puesto al usuario, y sólo ése.
    #
    # Distingue el bloqueo automático por intentos fallidos (que sí levanta) de una baja administrativa (que respeta),
    # mirando el atributo disabledReason que escribe Keycloak. Pensado para un flujo de "he olvidado mi contraseña":
    # quien falló diez veces recupera el acceso, y quien fue dado de baja a propósito sigue de baja.
    #
    # @param [String] user_id Id del usuario en Keycloak (uuid)
    # @return [Symbol] :temporary_lockout_cleared o :permanent_lockout_cleared si se levantó el bloqueo,
    #   :disabled_by_admin si el usuario está deshabilitado por un administrador y no se ha tocado
    def unlock_user!(user_id)
      TeimasAuthenticationSystem::Keycloak::ManagementSystem.unlock_user!(
        @configuration,
        @auth_server_url,
        @realm,
        @client_id,
        @client_secret,
        user_id
      )
    rescue Exception => e
      raise e if e.is_a?(TeimasAuthenticationSystemError)

      Rails.logger.error("TeimasAuthenticationSystem::Client Error al desbloquear #{user_id}. exception:#{e.class} (#{e.message}) #{e.backtrace.join("\n")}")
      case e
      when RestClient::ExceptionWithResponse
        raise(KeycloakApiError.new("Error al desbloquear usuario en TeimasID", e.http_code, e.response.try(:body)))
      else
        raise(TeimasAuthenticationSystemError, "Error al desbloquear usuario en TeimasID")
      end
    end

    # Pide a Keycloak que envíe al usuario el correo con el enlace para crear una contraseña nueva. Pensado para el
    # "he olvidado mi contraseña" de la aplicación: un solo correo, enviado por Keycloak, y la contraseña no pasa por
    # la aplicación. No desbloquea: usar unlock_user! antes si procede.
    #
    # @param [String] user_id Id del usuario en Keycloak (uuid)
    # @param [String] redirect_uri URI de redirección válida del cliente a la que vuelve el usuario al terminar
    def send_update_password_email!(user_id, redirect_uri = nil)
      raise(TeimasAuthenticationSystemError, "Es necesario indicar el usuario") if user_id.blank?

      TeimasAuthenticationSystem::Keycloak::ManagementSystem.send_update_password_email!(
        @configuration,
        @auth_server_url,
        @realm,
        @client_id,
        @client_secret,
        user_id,
        redirect_uri
      )
      true
    rescue Exception => e
      raise e if e.is_a?(TeimasAuthenticationSystemError)

      Rails.logger.error("TeimasAuthenticationSystem::Client Error al pedir el correo de cambio de contraseña de #{user_id}. exception:#{e.class} (#{e.message}) #{e.backtrace.join("\n")}")
      case e
      when RestClient::ExceptionWithResponse
        # 400 si el realm no tiene SMTP configurado o el usuario está deshabilitado
        raise(KeycloakApiError.new("Error al pedir el correo de cambio de contraseña en TeimasID", e.http_code, e.response.try(:body)))
      else
        raise(TeimasAuthenticationSystemError, "Error al pedir el correo de cambio de contraseña en TeimasID")
      end
    end

    # Loggea al usuario en keycloak y guarda en el cliente
    # @return [TeimasAuthenticationSystem::SessionInfo | nil] Devuelve la información del usuario o nil si no se ha podido realizar el login
    def login!(redirect_uri, session_code)
      if redirect_uri.blank? || session_code.blank?
        raise(TeimasAuthenticationSystemError, "Es necesario indicar un codigo de sesión y una URL de redirección")
      end

      session = session_info(session_code, redirect_uri)
      if session.blank?
        raise(TeimasAuthenticationSystemError, "Código de sesión invalido, no se encuentra keycloak_session_info")
      end
      session
    end

    # Refresca la sesión actual utilizando el token de refresco ofrecido en la sesión anterior.
    # @return Devuelve la información de la sesión (o nil si ha fallado el refresco):
    # - access_token: Token de sesión
    # - expires_in: Tiempo de expiración del token de sesión en segundos
    # - refresh_expires_in: Tiempo de expiración del token de refresco de la sesión en segundos
    # - refresh_token: Token de refresco de la sesión
    # - token_type: Tipo del token, normalmente Bearer
    # - not-before-policy: Configuración que especifica si el hecho de emitir un token hace inválidos los tokens anteriores.
    # - session_state: Id de la sesión de Keycloak
    # - scope: Roles asociados al usuario que ha generado el token
    def refresh_session(refresh_token)
      response = TeimasAuthenticationSystem::Keycloak::Users.find_user_token_by_refresh_token(@configuration, @client_id, @client_secret, refresh_token)
      if response.present? && (refresh_session_response = JSON.parse(response)) && refresh_session_response["access_token"].present?
        TeimasAuthenticationSystem::SessionInfo.new({
          :id_token => refresh_session_response["id_token"],
          :refresh_token => refresh_session_response["refresh_token"],
          :expires_at => DateTime.now + refresh_session_response["expires_in"].seconds
        })
      else
        nil
      end
    rescue Exception => exception
      Rails.logger.error("TeimasAuthenticationSystem::Client.refresh_session refresh_token:'#{refresh_token}', exception:#{exception.class} (#{exception.message})")
      nil
    end

    # Desloguea el usuario.
    # @return Devuelve true o false dependiendo de si se ha podido realizar el Logout
    def logout(id_token, refresh_token = '', redirect_url = '')
      TeimasAuthenticationSystem::Keycloak::Users.users_logout(@configuration, @client_id, @client_secret, id_token, refresh_token, redirect_url)
    end

    # Devuelve si el usuario está autorizado en la aplicación actual comprobando
    # si el mismo está incluido en el grupo de Keycloak asociado a la aplicación
    # LEGACY: Actualmente KeyCloak no autoriza por aplicación.
    # def is_user_authorized_in_app?
    #   user_roles.present? && user_roles.include?("#{APP_ROLE_NAME}")
    # end

    #################################################################
    # MÉTODOS PRIVADOS
    #################################################################
    private

    # Devuelve la información de la sesión asociada a un usuario que se registró correctamente en Keycloak.
    # @return [Hash<String, Object>] Devuelve la información de la sesión (o nil si ha fallado):
    # - access_token: Token de sesión
    # - expires_in: Tiempo de expiración del token de sesión en segundos
    # - refresh_expires_in: Tiempo de expiración del token de refresco de la sesión en segundos
    # - refresh_token: Token de refresco de la sesión
    # - token_type: Tipo del token, normalmente Bearer
    # - not-before-policy: Configuración que especifica si el hecho de emitir un token hace inválidos los tokens anteriores.
    # - session_state: Id de la sesión de Keycloak
    # - scope: Roles asociados al usuario que ha generado el token
    def session_info(code, redirect_uri)
      response = TeimasAuthenticationSystem::Keycloak::Users.find_user_token_by_code(@configuration, @client_id, @client_secret, code, redirect_uri)
      if response.present? && (parsed_session_info = JSON.parse(response))
        TeimasAuthenticationSystem::SessionInfo.new({
          :access_token => parsed_session_info["access_token"],
          :id_token => parsed_session_info["id_token"],
          :refresh_token => parsed_session_info["refresh_token"],
          :expires_at => DateTime.now + parsed_session_info["expires_in"].seconds
        })
      end
    rescue Exception => exception
      Rails.logger.error("TeimasAuthenticationSystem::Client.session_info code:'#{code}', exception:#{exception.class} (#{exception.message})")
      nil
    end

    # Devuelve la información de un usuario a partir de su token de acceso.
    #  WARNING: Una vez recuperado es necesario comprobar que el sub coincide con el del access_token proporcionado
    # @return [TeimasAuthenticationSystem::UserInfo] Devuelve la información de la sesión (o nil si ha fallado):
    # - access_token: Token de sesión
    # - expires_in: Tiempo de expiración del token de sesión en segundos
    # - refresh_expires_in: Tiempo de expiración del token de refresco de la sesión en segundos
    # - refresh_token: Token de refresco de la sesión
    # - token_type: Tipo del token, normalmente Bearer
    # - not-before-policy: Configuración que especifica si el hecho de emitir un token hace inválidos los tokens anteriores.
    # - session_state: Id de la sesión de Keycloak
    # - scope: Roles asociados al usuario que ha generado el token
    def user_info(access_token)
      response = TeimasAuthenticationSystem::Keycloak::Users.find_user_info_by_access_token(@configuration, access_token)
      if response.present? && (parsed_user_info = JSON.parse(response))
        decoded_access_token_payload, decoded_id_token_header = JWT.decode(access_token, nil, false)
        if decoded_access_token_payload["sub"] == parsed_user_info["sub"]
          TeimasAuthenticationSystem::UserInfo.new(
            :info => parsed_user_info,
            :email => parsed_user_info["email"],
            :roles => parsed_user_info["roles"],
            :uuid => parsed_user_info["sub"]
          )
        end
      end
    rescue Exception => exception
      Rails.logger.error("TeimasAuthenticationSystem::Client.user_info exception:#{exception.class} (#{exception.message})")
      nil
    end
  end

end
