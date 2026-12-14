require 'spec_helper_acceptance'

test_name 'pam class'

describe 'pam class' do
  let(:manifest) do
    <<~EOS
      include 'pam'
    EOS
  end

  hosts.each do |host|
    # Exercise noop from a clean (uninstalled) state: on a fresh node the Sicura
    # console previews the module with `puppet apply --noop`, which must not error
    # even though nothing pam manages exists yet. Real idempotence is covered
    # by the applies below. A post-convergence noop check is deliberately omitted:
    # `puppet apply --noop --detailed-exitcodes` always exits 0, so it could never
    # fail and would test nothing.
    context 'in noop mode from a clean state' do
      # Setup, not an assertion: as before(:context) a failure errors this context
      # rather than aborting the whole suite under .rspec's --fail-fast. `puppet
      # resource` exits 0 whether it removes the package or finds it already absent
      # (no --detailed-exitcodes), so no acceptable_exit_codes override is needed.
      before(:context) do
        on(host, 'puppet resource package pam ensure=absent')
      end

      it 'applies without errors in noop mode' do
        apply_manifest_on(host, manifest, catch_failures: true, noop: true)
      end
    end

    context "on #{host}" do
      context 'default parameters' do
        def os_major(host)
          on(host, 'facter -p os.release.major').stdout.strip.to_i
        end

        it 'works with no errors' do
          apply_manifest_on(host, manifest, catch_failures: true)
        end

        it 'is idempotent' do
          apply_manifest_on(host, manifest, { catch_changes: true })
        end

        it 'does not replace authconfig and authselect should do nothing if not forced' do
          skip('authselect works differently on el10+ and does not require --force') unless os_major(host) < 10
          # Install the authconfig package if it doesn't exist
          on(host, 'dnf install -y authconfig')

          # OEL symlinks this internally
          result = on(host, 'ls -l /usr/sbin/authconfig', accept_all_exit_codes: true)
          expect(result.stdout).not_to include('simp_auth')

          result = on(host, '/usr/bin/authselect select sssd', accept_all_exit_codes: true)
          expect(result.stderr).to include('Refusing to activate profile')
          apply_manifest_on(host, manifest, { catch_changes: true })
        end
      end
      context 'with use_authselect set to true' do
        let(:manifest) do
          <<~EOS
            class { 'pam':
              use_authselect => true,
            }
          EOS
        end

        it 'applies the manifest without error' do
          apply_manifest_on(host, manifest, catch_failures: true)
        end

        it 'is idempotent' do
          apply_manifest_on(host, manifest, { catch_changes: true })
        end

        it 'activates the simp authselect profile' do
          result = on(host, '/usr/bin/authselect current')
          expect(result.stdout).to match(%r{Profile ID:\s+simp})
        end

        it 'matches content of /etc/authselect/password-auth to /usr/share/authselect/vendor/simp/password-auth' do
          on(host, 'dnf install -y diffutils') unless host.check_for_command('diff')
          # Compare the two files ignoring comments and newlines, authselect adds some comments and blank lines when selecting a profile
          result = on(host, 'diff <(grep -v "^\s*#" /etc/authselect/password-auth | tr -d "\n") <(grep -v "^\s*#" /usr/share/authselect/vendor/simp/password-auth | tr -d "\n")',
accept_all_exit_codes: true)
          expect(result.exit_code).to eq(0)
        end
      end

      context 'with an existing authselect profile' do
        let(:base_manifest) do
          <<~EOS
            class { 'pam':
              use_authselect            => true,
              authselect_manage_profile => false,
              authselect_profile_name   => 'custom/existing',
              manage_faillock_conf      => true,
          EOS
        end
        let(:manifest) { "#{base_manifest}}\n" }

        def authselect_current(host)
          on(host, '/usr/bin/authselect current').stdout
        end

        before(:context) do
          on(host, '/usr/bin/authselect create-profile -b sssd existing') unless host.file_exist?('/etc/authselect/custom/existing')
          on(host, '/usr/bin/authselect select --force custom/existing with-faillock with-pamaccess')
        end

        it 'applies the manifest without error' do
          apply_manifest_on(host, manifest, catch_failures: true)
        end

        it 'is idempotent' do
          apply_manifest_on(host, manifest, { catch_changes: true })
        end

        it 'keeps the existing profile and its features' do
          current = authselect_current(host)
          expect(current).to match(%r{Profile ID:\s+custom/existing})
          expect(current).to include('with-faillock')
          expect(current).to include('with-pamaccess')
        end

        it 'leaves the authselect configuration valid' do
          on(host, '/usr/bin/authselect check')
          on(host, 'test -L /etc/pam.d/system-auth')
          on(host, 'test -L /etc/pam.d/password-auth')
        end

        it 'still manages the files outside the profile stack' do
          on(host, 'grep -qx "deny=5" /etc/security/faillock.conf')
        end

        context 'with authselect_profile_options set' do
          let(:manifest) { "#{base_manifest}  authselect_profile_options => ['with-faillock'],\n}\n" }

          it 'applies the manifest without error' do
            apply_manifest_on(host, manifest, catch_failures: true)
          end

          it 'is idempotent' do
            apply_manifest_on(host, manifest, { catch_changes: true })
          end

          it 'selects the profile with exactly those features' do
            current = authselect_current(host)
            expect(current).to match(%r{Profile ID:\s+custom/existing})
            expect(current).to include('with-faillock')
            expect(current).not_to include('with-pamaccess')
            on(host, '/usr/bin/authselect check')
          end
        end
      end
    end
  end
end
