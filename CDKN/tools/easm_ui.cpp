// easm_ui.cpp - Giao diện điều khiển: ./easm_ui rồi chọn bộ dữ liệu / mục tiêu trên trình duyệt
// Chỉ lắng nghe trên 127.0.0.1. Mỗi lựa chọn chạy ./easm trong ketqua/<tên>/ nên có lịch sử snapshot riêng.
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <sstream>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

using json = nlohmann::json;
namespace fs = std::filesystem;

static fs::path ROOT;          // thư mục dự án (nơi chứa easm_ui)
static pid_t child = -1;       // tiến trình easm đang chạy
static std::string run_key;    // bộ dữ liệu của lần chạy gần nhất
static int run_exit = 0;

static std::string read_file(const fs::path& p) {
    std::ifstream in(p, std::ios::binary);
    std::stringstream s;
    s << in.rdbuf();
    return s.str();
}

// Đọc .env ở thư mục dự án để easm (chạy trong thư mục con) vẫn nhận được API key
static void load_dotenv() {
    std::ifstream in(ROOT / ".env");
    std::string line;
    while (std::getline(in, line)) {
        const size_t eq = line.find('=');
        if (line.empty() || line[0] == '#' || eq == std::string::npos) continue;
        std::string key = line.substr(0, eq), val = line.substr(eq + 1);
        if (key.rfind("export ", 0) == 0) key = key.substr(7);
        while (!val.empty() && (val.back() == '\r' || val.back() == ' ')) val.pop_back();
        if (val.size() >= 2 && (val.front() == '"' || val.front() == '\'') && val.back() == val.front())
            val = val.substr(1, val.size() - 2);
        if (!key.empty() && !val.empty()) setenv(key.c_str(), val.c_str(), 0);
    }
}

// Các mục tiêu online lấy từ data/target_<tên>.json
static std::vector<std::string> targets() {
    std::vector<std::string> out;
    for (const auto& f : fs::directory_iterator(ROOT / "data")) {
        const std::string name = f.path().stem().string();
        if (f.path().extension() == ".json" && name.rfind("target_", 0) == 0 && name != "target_chung")
            out.push_back(name.substr(7));
    }
    std::sort(out.begin(), out.end());
    return out;
}

static bool is_offline(const std::string& key) {
    return key == "sample" || key == "kichban_ruiro" || key == "kichban_T1";
}

static bool is_known(const std::string& key) {
    const auto t = targets();
    return is_offline(key) || key == "chung_3_cong_ty" || std::find(t.begin(), t.end(), key) != t.end();
}

// Gộp mọi mục tiêu công ty (trừ vulnweb) thành một file
static fs::path merge_targets() {
    json out;
    out["targets"] = json::array();
    for (const auto& name : targets()) {
        if (name == "vulnweb") continue;
        const json one = json::parse(read_file(ROOT / "data" / ("target_" + name + ".json")));
        for (const auto& t : one.at("targets")) out["targets"].push_back(t);
    }
    const fs::path file = ROOT / "data" / "target_chung.json";
    std::ofstream(file) << out.dump(2);
    return file;
}

static void start_run(const std::string& key, bool fast) {
    const fs::path dir = ROOT / "ketqua" / key;
    fs::create_directories(dir);
    // giữ lại báo cáo lần trước, phòng khi nguồn online bị lỗi
    for (const char* f : {"easm_report.html", "easm_knowledge_graph.json"}) {
        if (!fs::exists(dir / f)) continue;
        const fs::path p(f);
        fs::copy_file(dir / f, dir / (p.stem().string() + "_truoc" + p.extension().string()),
                      fs::copy_options::overwrite_existing);
    }

    fs::path input;
    if (key == "sample") input = ROOT / "data" / "sample_osint_passive.json";
    else if (is_offline(key)) input = ROOT / "data" / (key + ".json");
    else if (key == "chung_3_cong_ty") input = merge_targets();
    else input = ROOT / "data" / ("target_" + key + ".json");

    std::vector<std::string> args = {(ROOT / "easm").string(), "--input", input.string()};
    if (!is_offline(key)) {
        args.insert(args.end(), {"--online-dns", "--online-ports"});
        if (!fast) args.push_back("--online-ct");
        if (!fast && key != "chung_3_cong_ty") args.push_back("--online-docs");
    }
    // T1 được so sánh với lần chạy gần nhất của kichban_ruiro (nếu có)
    const fs::path base = ROOT / "ketqua" / "kichban_ruiro" / "snapshot_curr.json";
    if (key == "kichban_T1" && fs::exists(base)) args.insert(args.end(), {"--prev-snapshot", base.string()});

    run_key = key;
    child = fork();
    if (child == 0) {
        const int log = open((dir / "log.txt").c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (log < 0 || chdir(dir.c_str()) != 0) _exit(126);
        dup2(log, 1);
        dup2(log, 2);
        std::vector<char*> argv;
        for (auto& a : args) argv.push_back(a.data());
        argv.push_back(nullptr);
        execv(argv[0], argv.data());
        _exit(127);
    }
}

static void poll_child() {
    int status = 0;
    if (child > 0 && waitpid(child, &status, WNOHANG) == child) {
        run_exit = WIFEXITED(status) ? WEXITSTATUS(status) : 1;
        child = -1;
    }
}

// Ô điều khiển được gắn ngay dưới tên hệ thống ở khung bên phải
static const char* PANEL = R"PANEL(
<style>
#run-panel{background:#17243a;border:1px solid #2d3d57;border-radius:10px;padding:12px;margin:0 0 12px;font-size:12px}
#run-panel label{display:block;color:#b6c5d8;font-size:11px;font-weight:600;margin:8px 0 4px}
#run-panel select,#run-panel button{width:100%;font:inherit;color:#e8eef7;background:#101b2d;border:1px solid #354760;border-radius:6px;padding:8px}
#run-panel button{cursor:pointer}#run-panel button:disabled,#run-panel select:disabled{opacity:.5;cursor:default}
#run-panel #runBtn{margin-top:10px;border:0;background:linear-gradient(100deg,#0284c7,#2563eb);font-weight:700}
#run-panel .two{display:grid;grid-template-columns:1fr 1fr;gap:7px;margin-top:8px}
#run-panel #runState{margin-top:8px;color:#9aabc0;font-size:11px;white-space:pre-wrap;word-break:break-word}
</style>
<script>
(() => {
  const cfg = __CFG__;
  const box = document.createElement('div');
  box.id = 'run-panel';
  box.innerHTML = `
    <label>Bộ dữ liệu / kịch bản</label>
    <select id="dataset">
      <option value="sample">Dữ liệu mẫu (sample)</option>
      <option value="kichban_ruiro">Sample mở rộng (kichban_ruiro)</option>
      <option value="kichban_T1">So sánh thay đổi (kichban_T1)</option>
      <option value="online">Quét mục tiêu thực tế (online)</option>
    </select>
    <label>Mục tiêu khảo sát</label><select id="target"></select>
    <label>Nguồn thu thập</label>
    <select id="mode">
      <option value="full">Đầy đủ: CT, DNS, cổng, tài liệu</option>
      <option value="fast">Nhanh: DNS, cổng (khi crt.sh/Wayback lỗi)</option>
    </select>
    <button id="runBtn">▶ Chạy</button>
    <div class="two"><button id="viewBtn">Xem giao diện</button><button id="reportBtn">Báo cáo JSON ↗</button></div>
    <div id="runState"></div>`;
  document.querySelector('#side-panel h2').after(box);
  const $ = id => box.querySelector('#' + id);
  cfg.targets.forEach(t => $('target').add(new Option(t + (cfg.done.includes(t) ? ' ✓' : ''), t)));
  $('target').add(new Option('Chung các công ty (1 map)', 'chung_3_cong_ty'));
  const offline = ['sample', 'kichban_ruiro', 'kichban_T1'];
  if (cfg.key) {
    $('dataset').value = offline.includes(cfg.key) ? cfg.key : 'online';
    if (!offline.includes(cfg.key)) $('target').value = cfg.key;
  }
  const key = () => $('dataset').value === 'online' ? $('target').value : $('dataset').value;
  const sync = () => { $('target').disabled = $('mode').disabled = $('dataset').value !== 'online'; };
  $('dataset').onchange = sync;
  sync();
  const say = text => { $('runState').textContent = text; };
  say(cfg.key ? (cfg.done.includes(cfg.key) ? 'Đang xem kết quả: ' + cfg.key : cfg.key + ': chưa có kết quả, bấm Chạy')
              : 'Chọn bộ dữ liệu rồi bấm Chạy');
  $('viewBtn').onclick = () => { location.href = '/?key=' + key(); };
  $('reportBtn').onclick = () => {
    if (cfg.done.includes(key())) window.open('/report?key=' + key(), '_blank');
    else say(key() + ': chưa có báo cáo, hãy bấm Chạy trước');
  };
  let started = 0;
  async function watch() {
    const s = await (await fetch('/status')).json();
    if (s.running) {
      $('runBtn').disabled = true;
      started = started || Date.now();
      say(`Đang chạy ${s.key}... ${Math.round((Date.now() - started) / 1000)} giây\n${s.log}`);
      setTimeout(watch, 1000);
    } else if (started) {
      if (s.exit === 0) location.href = '/?key=' + s.key;
      else { started = 0; $('runBtn').disabled = false; say('Chạy lỗi:\n' + s.log); }
    }
  }
  $('runBtn').onclick = async () => {
    $('runBtn').disabled = true;
    const r = await fetch(`/run?key=${key()}&mode=${$('mode').value}`, { method: 'POST', headers: { 'X-EASM': '1' } });
    if (!r.ok) { $('runBtn').disabled = false; say(await r.text()); return; }
    started = Date.now();
    watch();
  };
  fetch('/status').then(r => r.json()).then(s => { if (s.running) watch(); });
  if (cfg.warn) say($('runState').textContent + '\n' + cfg.warn);
})();
</script>
)PANEL";

static const char* EMPTY_PAGE = R"PAGE(<!doctype html><html lang="vi"><head><meta charset="utf-8"><title>EASM Knowledge Graph</title>
<style>body{margin:0;background:#0b1120;color:#e2e8f0;font-family:Arial,sans-serif;display:grid;grid-template-columns:minmax(0,1fr) 360px;height:100vh}
main{display:grid;place-items:center;color:#64748b}#side-panel{background:#0f172a;border-left:1px solid #1e293b;padding:16px;overflow:auto}
h2{font-size:16px;color:#38bdf8}</style></head><body><main>Chưa có bản đồ. Chọn bộ dữ liệu ở bên phải rồi bấm Chạy.</main>
<div id="side-panel"><h2>EASM Knowledge Graph Inspector</h2></div></body></html>)PAGE";

static std::string dashboard(const std::string& key) {
    const fs::path dir = ROOT / "ketqua" / key;
    const bool has = !key.empty() && fs::exists(dir / "easm_report.html");
    std::string page = has ? read_file(dir / "easm_report.html") : EMPTY_PAGE;

    json cfg = {{"key", key}, {"targets", targets()}, {"done", json::array()}, {"warn", ""}};
    std::vector<std::string> keys = {"sample", "kichban_ruiro", "kichban_T1", "chung_3_cong_ty"};
    for (const auto& t : targets()) keys.push_back(t);
    for (const auto& k : keys)
        if (fs::exists(ROOT / "ketqua" / k / "easm_report.html")) cfg["done"].push_back(k);
    std::istringstream log(has ? read_file(dir / "log.txt") : "");
    std::string line, warn;
    for (int n = 0; n < 4 && std::getline(log, line);)
        if (line.find("[WARN]") != std::string::npos) { warn += line + "\n"; ++n; }
    cfg["warn"] = warn;

    std::string data = cfg.dump(-1, ' ', false, json::error_handler_t::replace), safe;
    for (char c : data) {
        if (c == '<') safe += "\\u003c";
        else safe += c;
    }
    std::string panel = PANEL;
    panel.replace(panel.find("__CFG__"), 7, safe);
    const size_t at = page.rfind("</body>");
    page.insert(at == std::string::npos ? page.size() : at, panel);
    return page;
}

static void reply(int fd, const std::string& status, const std::string& type, const std::string& body) {
    const std::string out = "HTTP/1.1 " + status + "\r\nContent-Type: " + type +
                            "; charset=utf-8\r\nContent-Length: " + std::to_string(body.size()) +
                            "\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n" + body;
    for (size_t sent = 0; sent < out.size();) {
        const ssize_t n = send(fd, out.data() + sent, out.size() - sent, 0);
        if (n <= 0) return;
        sent += static_cast<size_t>(n);
    }
}

static std::string param(const std::string& query, const std::string& name) {
    std::istringstream parts(query);
    std::string part;
    while (std::getline(parts, part, '&'))
        if (part.rfind(name + "=", 0) == 0) return part.substr(name.size() + 1);
    return "";
}

static std::string to_lower_trim(std::string s) {
    size_t a = s.find_first_not_of(" \t\r\n");
    if (a == std::string::npos) return "";
    s = s.substr(a, s.find_last_not_of(" \t\r\n") - a + 1);
    for (auto& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

static std::map<std::string, std::string> parse_headers(const std::string& header_block) {
    std::map<std::string, std::string> out;
    std::istringstream ss(header_block);
    std::string line;
    std::getline(ss, line);  // bỏ dòng request line đầu tiên
    while (std::getline(ss, line)) {
        const size_t colon = line.find(':');
        if (colon == std::string::npos) continue;
        std::string key = to_lower_trim(line.substr(0, colon));
        std::string val = to_lower_trim(line.substr(colon + 1));
        if (!key.empty()) out[key] = val;
    }
    return out;
}

static void handle(int fd, int port) {
    pollfd p{fd, POLLIN, 0};
    if (poll(&p, 1, 1000) <= 0) return;   // trình duyệt hay mở sẵn kết nối rồi không gửi gì
    char buf[8192];
    const ssize_t n = recv(fd, buf, sizeof buf, 0);
    if (n <= 0) return;
    const std::string req(buf, static_cast<size_t>(n));
    const size_t header_end = req.find("\r\n\r\n");
    if (header_end == std::string::npos) return reply(fd, "400 Bad Request", "text/plain", "Bad Request");

    const std::string header_block = req.substr(0, header_end);
    std::istringstream first(header_block);
    std::string method, target;
    first >> method >> target;
    const auto headers = parse_headers(header_block);

    // chỉ chấp nhận đúng địa chỉ cục bộ ở HTTP header (không tìm trong body), tránh trang web khác gọi vào
    const std::string pstr = std::to_string(port);
    const std::string host = headers.count("host") ? headers.at("host") : "";
    if (host != "127.0.0.1:" + pstr && host != "localhost:" + pstr)
        return reply(fd, "403 Forbidden", "text/plain", "Forbidden");

    const size_t q = target.find('?');
    const std::string path = target.substr(0, q), query = q == std::string::npos ? "" : target.substr(q + 1);
    const std::string key = param(query, "key");
    if (!key.empty() && !is_known(key)) return reply(fd, "404 Not Found", "text/plain", "Không có bộ dữ liệu này");
    poll_child();

    if (method == "GET" && path == "/") return reply(fd, "200 OK", "text/html", dashboard(key));
    if (method == "GET" && path == "/report" && !key.empty()) {
        const fs::path file = ROOT / "ketqua" / key / "easm_knowledge_graph.json";
        if (fs::exists(file)) return reply(fd, "200 OK", "application/json", read_file(file));
    }
    if (method == "GET" && path == "/status") {
        std::string log = run_key.empty() ? "" : read_file(ROOT / "ketqua" / run_key / "log.txt");
        if (log.size() > 600) log = log.substr(log.size() - 600);
        const json s = {{"running", child > 0}, {"key", run_key}, {"exit", run_exit}, {"log", log}};
        return reply(fd, "200 OK", "application/json", s.dump(-1, ' ', false, json::error_handler_t::replace));
    }
    if (method == "POST" && path == "/run" && !key.empty()) {
        const bool has_csrf = headers.count("x-easm") && headers.at("x-easm") == "1";
        const bool ok_origin = !headers.count("origin") ||
                               headers.at("origin") == "http://127.0.0.1:" + pstr ||
                               headers.at("origin") == "http://localhost:" + pstr;
        const bool ok_fetch = !headers.count("sec-fetch-site") ||
                              headers.at("sec-fetch-site") == "same-origin" ||
                              headers.at("sec-fetch-site") == "none";
        if (!has_csrf || !ok_origin || !ok_fetch)
            return reply(fd, "403 Forbidden", "text/plain", "Forbidden");
        if (child > 0) return reply(fd, "409 Conflict", "text/plain", "Đang chạy " + run_key + ", hãy đợi xong");
        start_run(key, param(query, "mode") == "fast");
        return reply(fd, "200 OK", "text/plain", "OK");
    }
    reply(fd, "404 Not Found", "text/plain", "Không tìm thấy");
}

int main(int argc, char* argv[]) {
    const bool open_browser = !(argc > 1 && std::string(argv[1]) == "--no-browser");
    signal(SIGPIPE, SIG_IGN);
    try {
        ROOT = fs::read_symlink("/proc/self/exe").parent_path();
        if (!fs::exists(ROOT / "easm") || !fs::is_directory(ROOT / "data"))
            throw std::runtime_error("Thiếu ./easm hoặc data/, hãy chạy: make");
        load_dotenv();

        const int server = socket(AF_INET, SOCK_STREAM, 0);
        const int yes = 1;
        setsockopt(server, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof yes);
        fcntl(server, F_SETFD, FD_CLOEXEC);
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        int port = 8080;
        for (; port < 8090; ++port) {
            addr.sin_port = htons(static_cast<uint16_t>(port));
            if (bind(server, reinterpret_cast<sockaddr*>(&addr), sizeof addr) == 0) break;
        }
        if (port == 8090 || listen(server, 16) != 0) throw std::runtime_error("Không mở được cổng 8080-8089");

        const std::string url = "http://127.0.0.1:" + std::to_string(port) + "/";
        std::cout << "[OK] Giao diện: " << url << "  (Ctrl+C để tắt)" << std::endl;
        if (open_browser && fork() == 0) {
            execlp("xdg-open", "xdg-open", url.c_str(), static_cast<char*>(nullptr));
            _exit(127);
        }
        while (true) {
            const int fd = accept(server, nullptr, nullptr);
            if (fd < 0) continue;
            fcntl(fd, F_SETFD, FD_CLOEXEC);
            try {
                handle(fd, port);
            } catch (const std::exception& ex) {
                reply(fd, "500 Internal Server Error", "text/plain", ex.what());
            }
            close(fd);
            while (child <= 0 && waitpid(-1, nullptr, WNOHANG) > 0) {}
        }
    } catch (const std::exception& ex) {
        std::cerr << "[ERROR] " << ex.what() << "\n";
        return 1;
    }
}
