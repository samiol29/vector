import Foundation

/// What a widget shows, as plain values, so the rules are unit-tested here and the widget views stay trivial.
public struct WidgetPresentation: Equatable, Sendable {
    public enum Tone: Equatable, Sendable { case ok, attention, offline, stale }
    public var tone: Tone
    public var headline: String // "2 waiting", "1 working", "Idle", "Offline"
    public var detail: String // secondary line
    public var asOf: Date? // set whenever the data is not live: the view prints "as of hh:mm"
    public var link: URL // vector:// deep link

    public static func make(_ s: SurfaceSnapshot, now: Date) -> WidgetPresentation {
        let fresh = s.freshness(at: now)
        let inbox = URL(string: "vector://inbox")!, sessions = URL(string: "vector://sessions")!
        switch (s.link, fresh) {
        case (.unpaired, _): return .init(tone: .offline, headline: "Not paired", detail: "Open Vector to pair", asOf: nil, link: sessions)
        case (.authRequired, _): return .init(tone: .attention, headline: "Pair again", detail: "This iPhone was signed out", asOf: nil, link: sessions)
        case (_, .never): return .init(tone: .offline, headline: "No data yet", detail: "Open Vector", asOf: nil, link: sessions)
        default: break
        }
        let counts = body(s)
        switch fresh {
        case .stale: return .init(tone: .stale, headline: counts.headline, detail: counts.detail, asOf: s.generatedAt, link: s.approvals > 0 ? inbox : sessions)
        case .live: return .init(
                tone: s.approvals + s.attention > 0 ? .attention : .ok,
                headline: counts.headline,
                detail: counts.detail,
                asOf: nil,
                link: s.approvals > 0 ? inbox : sessions
            )
        default:
            // not confirmed live: say so with the time, and never "Online"
            return .init(
                tone: s.link == .offline ? .offline : .stale,
                headline: counts.headline,
                detail: counts.detail,
                asOf: s.generatedAt,
                link: s.approvals > 0 ? inbox : sessions
            )
        }
    }

    private static func body(_ s: SurfaceSnapshot) -> (headline: String, detail: String) {
        if s.approvals > 0 {
            return ("\(s.approvals) waiting", s.label ?? "approval needed")
        }
        if s.attention > 0 {
            return ("\(s.attention) need you", s.label ?? "attention needed")
        }
        if s.working > 0 {
            return ("\(s.working) working", s.label ?? "\(s.sessions) session" + (s.sessions == 1 ? "" : "s"))
        }
        if s.sessions > 0 {
            return ("Idle", "\(s.sessions) session" + (s.sessions == 1 ? "" : "s"))
        }
        return ("No sessions", "Nothing running")
    }

    /// When to ask WidgetKit for the next entries: now, when "live" lapses, when "stale" starts; then a bounded refresh. No polling loop.
    public static func timelineDates(_ s: SurfaceSnapshot, now: Date) -> (entries: [Date], reload: Date) {
        var dates = [now]
        for offset in [SurfaceSnapshot.liveWindow, SurfaceSnapshot.staleAfter] {
            let t = s.generatedAt.addingTimeInterval(offset)
            if s.generatedAt.timeIntervalSince1970 > 0, t > now {
                dates.append(t)
            }
        }
        return (dates.sorted(), now.addingTimeInterval(15 * 60))
    }
}
