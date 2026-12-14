require 'spec_helper'

describe 'pam' do
  on_supported_os.each do |os, os_facts|
    context "on #{os}" do
      let(:facts) { os_facts }

      context 'with default values' do
        it { is_expected.to compile.with_all_deps }
        it { is_expected.to create_class('pam') }
        it { is_expected.to create_class('pam::install').that_comes_before('Class[pam::config]') }
        it { is_expected.to contain_class('pam::config') }
        it { is_expected.to contain_package('pam').with_ensure('present') }
        it { is_expected.to contain_package('libpwquality').with_ensure('present') }
      end

      context 'with simp_options::pam=false' do
        let(:hieradata) { 'simp_options_pam_false' }

        it { is_expected.to compile.with_all_deps }
        it { is_expected.to create_class('pam') }
        it { is_expected.not_to create_class('pam::install') }
        it { is_expected.not_to contain_class('pam::config') }
      end

      context 'with enable=false' do
        let(:params) { { enable: false } }

        it { is_expected.to compile.with_all_deps }
        it { is_expected.to create_class('pam') }
        it { is_expected.not_to create_class('pam::install') }
        it { is_expected.not_to contain_class('pam::config') }
      end

      context 'with package_ensure=latest' do
        let(:params) { { package_ensure: 'latest' } }

        it { is_expected.to compile.with_all_deps }
        it { is_expected.to contain_package('pam').with_ensure('latest') }
        it { is_expected.to contain_package('libpwquality').with_ensure('latest') }
      end

      context 'with enable_ssh_agent_auth=false (default)' do
        it { is_expected.not_to contain_package('pam_ssh_agent_auth') }
      end

      context 'with enable_ssh_agent_auth=true' do
        let(:params) { { enable_ssh_agent_auth: true } }

        it { is_expected.to compile.with_all_deps }

        if os_facts.dig(:os, :release, :major).to_i >= 10
          # No pam_ssh_agent_auth package exists on EL10
          it { is_expected.not_to contain_package('pam_ssh_agent_auth') }
        else
          it { is_expected.to contain_package('pam_ssh_agent_auth').with_ensure('present') }
        end
      end

      context 'with enable_ssh_agent_auth=true and ssh_agent_auth_supported=true' do
        let(:params) { { enable_ssh_agent_auth: true, ssh_agent_auth_supported: true } }

        it { is_expected.to compile.with_all_deps }
        it { is_expected.to contain_package('pam_ssh_agent_auth').with_ensure('present') }
      end

      context 'with enable_ssh_agent_auth=true, ssh_agent_auth_supported=true and package_ensure=latest' do
        let(:params) { { enable_ssh_agent_auth: true, ssh_agent_auth_supported: true, package_ensure: 'latest' } }

        it { is_expected.to contain_package('pam_ssh_agent_auth').with_ensure('latest') }
      end

      context 'with all possible faillock params set' do
        let(:params) do
          {
            manage_faillock_conf: false,
            display_account_lock: false,
            deny: 6,
            faillock_audit: true,
            unlock_time: 600,
            fail_interval: 600,
            faillock_log_dir: '/var/log/faillock',
            faillock_no_log_info: true,
            faillock_local_users_only: true,
            faillock_nodelay: true,
            faillock_admin_group: 'admin',
            even_deny_root: true,
          }
        end

        it { is_expected.to compile.with_all_deps }
        # rubocop:disable Layout/LineLength
        it {
          is_expected.to contain_file('/etc/pam.d/password-auth').with_content(%r{auth     required      pam_faillock.so preauth silent deny=6 audit unlock_time=600 fail_interval=600 dir=/var/log/faillock no_log_info local_users_only nodelay admin_group=admin even_deny_root})
        }
        it {
          is_expected.to contain_file('/etc/pam.d/system-auth').with_content(%r{auth     required      pam_faillock.so preauth silent deny=6 audit unlock_time=600 fail_interval=600 dir=/var/log/faillock no_log_info local_users_only nodelay admin_group=admin even_deny_root})
        }
        # rubocop:enable Layout/LineLength
      end

      context 'with manage_faillock_conf=true' do
        let(:params) { { manage_faillock_conf: true } }

        it { is_expected.to compile.with_all_deps }
        it { is_expected.to contain_file('/etc/security/faillock.conf') }
      end

      context 'with all possible pwhistory params set' do
        let(:params) do
          {
            manage_pwhistory_conf: false,
            remember_debug: true,
            remember: 18,
            remember_for_root: true,
            remember_retry: 3,
            remember_file: '/etc/test/opasswd',
          }
        end

        it { is_expected.to compile.with_all_deps }
        # rubocop:disable Layout/LineLength
        it {
          is_expected.to contain_file('/etc/pam.d/password-auth').with_content(%r{password     required      pam_pwhistory.so use_authtok remember=18 retry=3 file=/etc/test/opasswd debug enforce_for_root})
        }
        it {
          is_expected.to contain_file('/etc/pam.d/system-auth').with_content(%r{password     required      pam_pwhistory.so use_authtok remember=18 retry=3 file=/etc/test/opasswd debug enforce_for_root})
        }
        # rubocop:enable Layout/LineLength
      end

      context 'with manage_pwhistory_conf=true' do
        let(:params) { { manage_pwhistory_conf: true } }

        it { is_expected.to compile.with_all_deps }
        it { is_expected.to contain_file('/etc/security/pwhistory.conf') }
      end

      context 'with inactive set' do
        let(:params) { { inactive: 35 } }

        it { is_expected.to compile.with_all_deps }
        it { is_expected.to contain_file('/etc/pam.d/password-auth').with_content(%r{^auth\s+requisite\s+pam_lastlog\.so inactive=35$}) }
        it { is_expected.to contain_file('/etc/pam.d/system-auth').with_content(%r{^auth\s+requisite\s+pam_lastlog\.so inactive=35$}) }
      end

      context 'with cert_auth set to try' do
        let(:params) do
          {
            cert_auth: 'try',
            sssd: true,
          }
        end

        it { is_expected.to compile.with_all_deps }
        it { is_expected.to contain_file('/etc/pam.d/password-auth').with_content(%r{^auth     \[success=done authinfo_unavail=ignore ignore=ignore default=die\] pam_sss.so try_cert_auth$}) }
        it { is_expected.to contain_file('/etc/pam.d/password-auth').with_content(%r{^auth     sufficient    pam_sss.so forward_pass$}) }
        it { is_expected.to contain_file('/etc/pam.d/system-auth').with_content(%r{^auth     \[success=done authinfo_unavail=ignore ignore=ignore default=die\] pam_sss.so try_cert_auth$}) }
        it { is_expected.to contain_file('/etc/pam.d/system-auth').with_content(%r{^auth     sufficient    pam_sss.so forward_pass$}) }
        it { is_expected.to contain_file('/etc/pam.d/password-auth').with_content(%r{pam_sss\.so try_cert_auth\nauth     sufficient    pam_sss\.so forward_pass}) }
        it { is_expected.to contain_file('/etc/pam.d/system-auth').with_content(%r{pam_sss\.so try_cert_auth\nauth     sufficient    pam_sss\.so forward_pass}) }
      end

      context 'smartcard profile defaults to require_cert_auth when cert_auth is unset' do
        # Preserves the strict smartcard-only semantics that pam_pkcs11.so used
        # to provide via 'wait_for_card card_only' before it was replaced by
        # pam_sss.so.
        it { is_expected.to compile.with_all_deps }
        it { is_expected.to contain_file('/etc/pam.d/smartcard-auth').with_content(%r{^auth     sufficient    pam_sss\.so require_cert_auth$}) }
      end

      context 'with cert_auth set to require' do
        let(:params) do
          {
            cert_auth: 'require',
            sssd: true,
          }
        end

        it { is_expected.to compile.with_all_deps }
        it { is_expected.to contain_file('/etc/pam.d/password-auth').with_content(%r{^auth     \[success=done authinfo_unavail=ignore ignore=ignore default=die\] pam_sss.so require_cert_auth$}) }
        it { is_expected.to contain_file('/etc/pam.d/password-auth').with_content(%r{^auth     sufficient    pam_sss.so forward_pass$}) }
        it { is_expected.to contain_file('/etc/pam.d/system-auth').with_content(%r{^auth     \[success=done authinfo_unavail=ignore ignore=ignore default=die\] pam_sss.so require_cert_auth$}) }
        it { is_expected.to contain_file('/etc/pam.d/system-auth').with_content(%r{^auth     sufficient    pam_sss.so forward_pass$}) }
        it { is_expected.to contain_file('/etc/pam.d/password-auth').with_content(%r{pam_sss\.so require_cert_auth\nauth     sufficient    pam_sss\.so forward_pass}) }
        it { is_expected.to contain_file('/etc/pam.d/system-auth').with_content(%r{pam_sss\.so require_cert_auth\nauth     sufficient    pam_sss\.so forward_pass}) }
      end

      context 'with use_authselect set to true' do
        let(:params) { { use_authselect: true } }

        it { is_expected.to compile.with_all_deps }
        it {
          is_expected.to contain_authselect__custom_profile('simp').with(
          'base_profile'     => 'sssd',
          'vendor'           => true,
          'symlink_meta'     => true,
          'symlink_nsswitch' => true,
          'symlink_pam'      => false,
          'symlink_dconf'    => true,
        )
        }
        it { is_expected.to contain_class('authselect').with_profile('simp') }
        it { is_expected.to contain_file('/usr/share/authselect/vendor/simp/system-auth') }
        it { is_expected.not_to contain_file('/etc/pam.d/system-auth') }
        it { is_expected.to contain_pam__auth('system').that_comes_before('Class[authselect::config]') }
        it { is_expected.to contain_authselect__custom_profile('simp').that_comes_before('Pam::Auth[system]') }
      end

      context 'with use_authselect and authselect::profile_options in Hiera' do
        let(:hieradata) { 'pam_authselect_profile_options' }
        let(:params) { { use_authselect: true } }

        it { is_expected.to compile.with_all_deps }
        it { is_expected.to contain_class('authselect').with_profile('simp').with_profile_options(['with-faillock']) }
        it { is_expected.to contain_pam__auth('system').that_comes_before('Class[authselect::config]') }
      end

      context 'with use_authselect and authselect_profile_options' do
        let(:params) { { use_authselect: true, authselect_profile_options: ['with-mkhomedir'] } }

        it { is_expected.to compile.with_all_deps }
        it { is_expected.to contain_class('authselect').with_profile('simp').with_profile_options(['with-mkhomedir']) }
      end

      context 'with use_authselect and a different authselect_profile_name' do
        let(:params) { { use_authselect: true, authselect_profile_name: 'site' } }

        it { is_expected.to compile.with_all_deps }
        it { is_expected.to contain_authselect__custom_profile('site') }
        it { is_expected.to contain_class('authselect').with_profile('site') }
        it { is_expected.to contain_file('/usr/share/authselect/vendor/site/system-auth') }
        it { is_expected.not_to contain_file('/usr/share/authselect/vendor/simp/system-auth') }
      end

      context 'with use_authselect and auth_basedir set' do
        let(:params) { { use_authselect: true, auth_basedir: '/usr/share/authselect/vendor/other' } }

        it { is_expected.to compile.with_all_deps }
        it { is_expected.to contain_file('/usr/share/authselect/vendor/other/system-auth') }
      end

      context 'with use_authselect and authselect::profile_manage false in Hiera' do
        let(:hieradata) { 'pam_authselect_profile_manage_false' }
        let(:params) { { use_authselect: true } }

        it { is_expected.to compile.with_all_deps }
        it { is_expected.not_to contain_class('authselect::config') }
        it { is_expected.to contain_file('/usr/share/authselect/vendor/simp/system-auth') }
      end

      context 'with use_authselect and authselect_manage_profile false' do
        let(:params) do
          {
            use_authselect: true,
            authselect_manage_profile: false,
            authselect_profile_name: 'custom/vendorprofile',
            manage_faillock_conf: true,
          }
        end

        it { is_expected.to compile.with_all_deps }
        it { is_expected.not_to contain_class('authselect') }
        it { is_expected.to have_authselect__custom_profile_resource_count(0) }
        it { is_expected.to have_pam__auth_resource_count(0) }
        it { is_expected.not_to contain_file('/etc/pam.d/system-auth') }
        it { is_expected.not_to contain_file('/etc/pam.d/system-auth-ac') }
        it { is_expected.not_to contain_file('/usr/share/authselect/vendor/custom/vendorprofile/system-auth') }
        it { is_expected.to contain_file('/etc/pam.d/sudo') }
        it { is_expected.to contain_file('/etc/pam.d/other') }

        if os_facts[:os][:release][:major].to_i >= 8
          it { is_expected.to contain_file('/etc/security/faillock.conf') }
        end

        context 'with authselect_profile_options set' do
          let(:params) { super().merge(authselect_profile_options: ['with-faillock', 'with-mkhomedir']) }

          it { is_expected.to compile.with_all_deps }
          it {
            is_expected.to contain_class('authselect').with(
              profile: 'custom/vendorprofile',
              profile_options: ['with-faillock', 'with-mkhomedir'],
            )
          }
          it { is_expected.to have_authselect__custom_profile_resource_count(0) }
          it { is_expected.to have_pam__auth_resource_count(0) }
        end

        context 'with authselect_profile_options empty' do
          let(:params) { super().merge(authselect_profile_options: []) }

          it { is_expected.to compile.with_all_deps }
          it { is_expected.to contain_class('authselect').with(profile: 'custom/vendorprofile', profile_options: []) }
        end
      end
    end
  end
end
