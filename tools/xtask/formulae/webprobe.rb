class Webprobe < Formula
  desc "KDL-driven browser work-test and extraction CLI"
  homepage "https://github.com/ludvigalden/webprobe"
  version "__WEBPROBE_RELEASE_VERSION__"
  url "__WEBPROBE_RELEASE_URL__"
  sha256 "__WEBPROBE_RELEASE_SHA256__"

  def install
    bin.install "webprobe"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/webprobe --version")
  end
end
