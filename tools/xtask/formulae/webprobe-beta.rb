class WebprobeBeta < Formula
  desc "Pre-release builds of the webprobe browser work-test CLI"
  homepage "https://github.com/ludvigalden/webprobe"
  version "__WEBPROBE_RELEASE_VERSION__"
  url "__WEBPROBE_RELEASE_URL__"
  sha256 "__WEBPROBE_RELEASE_SHA256__"

  def install
    bin.install "webprobe" => "webprobe-beta"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/webprobe-beta --version")
  end
end
