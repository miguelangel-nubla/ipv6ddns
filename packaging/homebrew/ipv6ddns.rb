# The formula of the tap, miguelangel-nubla/homebrew-tap, as it is from 0.32.0: it installs the
# release's archive of the system and processor, as the program is built for each by the
# release itself. Its update.sh, beside it here, writes each version's URLs and checksums.
class Ipv6ddns < Formula
  desc "DNS names for every device on your network, wherever its addresses move"
  homepage "https://github.com/miguelangel-nubla/ipv6ddns"
  version "0.32.0"
  license "Apache-2.0"

  on_macos do
    on_arm do
      url "https://github.com/miguelangel-nubla/ipv6ddns/releases/download/v0.32.0/ipv6ddns_Darwin_arm64.tar.gz"
      sha256 "0000000000000000000000000000000000000000000000000000000000000000"
    end
    on_intel do
      url "https://github.com/miguelangel-nubla/ipv6ddns/releases/download/v0.32.0/ipv6ddns_Darwin_x86_64.tar.gz"
      sha256 "0000000000000000000000000000000000000000000000000000000000000000"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/miguelangel-nubla/ipv6ddns/releases/download/v0.32.0/ipv6ddns_Linux_arm64.tar.gz"
      sha256 "0000000000000000000000000000000000000000000000000000000000000000"
    end
    on_intel do
      url "https://github.com/miguelangel-nubla/ipv6ddns/releases/download/v0.32.0/ipv6ddns_Linux_x86_64.tar.gz"
      sha256 "0000000000000000000000000000000000000000000000000000000000000000"
    end
  end

  def install
    bin.install "ipv6ddns"
    man1.install "packaging/ipv6ddns.1"
    pkgshare.install "packaging/example.config.yaml"

    (buildpath/"config.yaml").write <<~YAML
      # Every key: https://github.com/miguelangel-nubla/ipv6ddns/blob/main/docs/reference/configuration.md
      # An example of every part: #{pkgshare}/example.config.yaml
      listeners:
        web:
          listen:
            - http://127.0.0.1:8053

      web:
        listeners:
          - web

      log:
        level: info
    YAML
    chmod 0600, "config.yaml"
    (etc/"ipv6ddns").install "config.yaml"
  end

  def caveats
    <<~EOS
      Edit #{etc}/ipv6ddns/config.yaml, and then start the service. Discovery
      asks the hosts with raw sockets, and so runs as root:
        sudo brew services start ipv6ddns
    EOS
  end

  service do
    run [opt_bin/"ipv6ddns", "--config", etc/"ipv6ddns/config.yaml"]
    keep_alive true
    require_root true
    working_dir etc/"ipv6ddns"
    log_path var/"log/ipv6ddns.log"
    error_log_path var/"log/ipv6ddns.log"
  end

  test do
    assert_match "ipv6ddns #{version}", shell_output("#{bin}/ipv6ddns --version")
    system bin/"ipv6ddns", "--check", "--config", etc/"ipv6ddns/config.yaml"
  end
end
