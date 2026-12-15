require 'spec_helper_acceptance'

test_name 'pam::login_securetty'

describe 'pam::login_securetty' do
  def password
    'S3cur3tty!T3st#Pw'
  end

  def manifest(value)
    "class { 'pam': login_securetty => #{value} }"
  end

  # Log in as root through /bin/login on a new pty, with the correct password.
  # /dev/ptmx hands out a pts, so that is the tty pam_securetty sees.
  def login_output(host)
    script = <<~EOS
      log_user 1
      set timeout 30
      spawn /bin/login root
      expect {
        "assword:" { send -- "#{password}\\r" }
        "incorrect" { exit 0 }
      }
      expect {
        "incorrect" { exit 0 }
        -re {[#$] $} { send "echo LOGGED-\\$(id -un)-IN; exit\\r" }
      }
      expect eof
    EOS
    create_remote_file(host, '/root/login_test.exp', script)
    on(host, 'expect /root/login_test.exp', accept_all_exit_codes: true).stdout
  end

  hosts.each do |host|
    context "on #{host}" do
      before(:context) do
        on(host, 'dnf install -y expect')
        on(host, 'umask 077; getent shadow root | cut -d: -f2 > /root/login_test.hash')
        on(host, "echo 'root:#{password}' | chpasswd")
        on(host, 'rm -f /etc/securetty')
      end

      after(:context) do
        # Put back root's original password field, which may be a locked one.
        # Without a saved field, before(:context) failed before changing it, and
        # restoring would set an empty password.
        if on(host, 'test -s /root/login_test.hash', accept_all_exit_codes: true).exit_code.zero?
          on(host, 'usermod -p "$(cat /root/login_test.hash)" root')
          on(host, 'test "$(getent shadow root | cut -d: -f2)" = "$(cat /root/login_test.hash)"')
        end
        on(host, 'rm -f /etc/securetty /root/login_test.exp /root/login_test.hash')
      end

      context 'when true, with no /etc/securetty' do
        it 'reports the change in noop mode without making it' do
          result = apply_manifest_on(host, manifest(true), catch_failures: true, noop: true)
          expect(result.output).to match(%r{Augeas\[pam login pam_securetty\].*noop})
          on(host, '! grep -q pam_securetty /etc/pam.d/login')
          on(host, 'test ! -e /etc/securetty')
        end

        it 'applies without errors' do
          apply_manifest_on(host, manifest(true), catch_failures: true)
        end

        it 'is idempotent' do
          apply_manifest_on(host, manifest(true), catch_changes: true)
        end

        it 'denies root without recording a faillock failure' do
          on(host, 'faillock --user root --reset')
          expect(login_output(host)).to match(%r{incorrect}i)
          expect(on(host, 'faillock --user root').stdout).not_to match(%r{\sV\s*$})
        end

        it 'allows root on a tty listed in /etc/securetty' do
          on(host, 'for i in $(seq 0 20); do echo pts/$i; done > /etc/securetty')
          expect(login_output(host)).to include('LOGGED-root-IN')
          apply_manifest_on(host, manifest(true), catch_changes: true)
        end
      end

      context 'when unset afterwards' do
        it 'leaves the restriction in place' do
          apply_manifest_on(host, manifest('undef'), catch_changes: true)
          on(host, 'grep -q pam_securetty /etc/pam.d/login')
        end
      end

      context 'when false' do
        it 'removes the restriction and is idempotent' do
          apply_manifest_on(host, manifest(false), catch_failures: true)
          apply_manifest_on(host, manifest(false), catch_changes: true)
          on(host, '! grep -q pam_securetty /etc/pam.d/login')
        end
      end
    end
  end
end
