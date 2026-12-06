// LinkHelmProbe — ONE diagnostic tool for SOCKS5, Fast A/B, health and driver.
// Subcommand results stay separate: one PASS never hides another FAIL.
#include "probe_common.h"

#include <cstdio>
#include <string>

namespace probe {

void RunSocks5(const Context& ctx, Reporter* rep);
void RunFastAb(const Context& ctx, Reporter* rep);
void RunHealth(const Context& ctx, Reporter* rep);
void RunDriver(const Context& ctx, Reporter* rep);

namespace {

void Usage() {
    std::printf(
        "LinkHelmProbe v0.6.7 - unified diagnostics (no route/DNS/firewall changes)\n"
        "\n"
        "  LinkHelmProbe.exe socks5   --phone <ip> [--port 8080] [--auth-file f]\n"
        "  LinkHelmProbe.exe fast-ab  --phone <ip> [--rounds 20] [--auth-file f]\n"
        "  LinkHelmProbe.exe health   --phone <ip> [--auth-file f]\n"
        "  LinkHelmProbe.exe driver   [--phone <ip>]   ( Administrator only )\n"
        "  LinkHelmProbe.exe all      --phone <ip> [--include-driver] [--auth-file f]\n"
        "\n"
        "Credentials are read from LH_PROBE_USER / LH_PROBE_PASS or a two-line\n"
        "auth file. They are never accepted on the command line or printed.\n"
        "Exit codes: 0 all required PASS, 1 failure, 2 SKIP/insufficient, 3 bad args.\n"
        "Result labels: PASS / FAIL / SKIP / NOT_RUN. SKIP is not a pass.\n");
}

bool NeedsAuth(const std::string& cmd) {
    return cmd == "socks5" || cmd == "fast-ab" || cmd == "health" || cmd == "all";
}

void Dispatch(const Context& ctx, Reporter* rep) {
    if (ctx.command == "socks5" || ctx.command == "all") RunSocks5(ctx, rep);
    if (ctx.command == "fast-ab" || ctx.command == "all") RunFastAb(ctx, rep);
    if (ctx.command == "health" || ctx.command == "all") RunHealth(ctx, rep);
    if (ctx.command == "driver" ||
        (ctx.command == "all" && ctx.include_driver)) RunDriver(ctx, rep);
}

}  // namespace

int Main(int argc, char** argv) {
    setvbuf(stdout, nullptr, _IONBF, 0);
    Context ctx;
    std::string error;
    if (!ParseArgs(argc, argv, &ctx, &error)) {
        Usage();
        if (!error.empty() && error != "help")
            std::printf("\n[ARGUMENT ERROR] %s\n", error.c_str());
        return 3;
    }
    WsaOwner wsa;
    Reporter rep;
    std::printf("=== LinkHelmProbe: %s ===\n", ctx.command.c_str());
    if (NeedsAuth(ctx.command) && (ctx.user.empty() || ctx.pass.empty())) {
        rep.Add("credentials", Verdict::Fail,
                "set LH_PROBE_USER/LH_PROBE_PASS or use --auth-file");
        rep.PrintSummary(ctx.command);
        return rep.ExitCode();
    }
    if (ctx.command == "driver" && ctx.phone.empty())
        std::printf("[INFO] no --phone: product-filter check will be SKIP\n");
    Dispatch(ctx, &rep);
    rep.PrintSummary(ctx.command);
    return rep.ExitCode();
}

}  // namespace probe

int main(int argc, char** argv) { return probe::Main(argc, argv); }
