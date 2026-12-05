from datetime import datetime, timedelta, timezone

from judged import checks, core

LEAD = [30, 14, 7, 1]
NOW = datetime(2026, 11, 24, tzinfo=timezone.utc)


def item(days):
    return core.Item("date", "x", NOW + timedelta(days=days))


def test_band():
    assert core.band(40, LEAD) is None
    assert core.band(20, LEAD) == 30
    assert core.band(10, LEAD) == 14
    assert core.band(0.5, LEAD) == 1
    assert core.band(-2, LEAD) == -1


def test_the_edges_of_a_band():
    assert core.days_left(item(1), NOW) == 1.0 and core.days_left(item(-2), NOW) == -2.0
    assert core.band(30, LEAD) == 30 and core.band(30.01, LEAD) is None
    assert core.band(0, LEAD) == 1 and core.band(-0.001, LEAD) == -1            # the very moment of expiry is not yet past it


def test_an_item_is_its_kind_name_and_date_whatever_the_details_say():
    a, b = core.Item("licence", "x", NOW, {"cost": 1}), core.Item("licence", "x", NOW, {"cost": 2})
    assert a == b and len({a, b}) == 1


def test_remember_keeps_only_what_could_not_be_looked_at():
    state = {"tls:gone": 7, "tls:seen": 14, "gpg:other": 7}
    seen = [core.Item("tls", "seen", NOW)]
    assert core.remember({"tls:new": 1}, state, seen, {"tls"}) == {"tls:gone": 7, "tls:new": 1}     # seen again: `due` decides
    assert core.remember({}, state, seen, set()) == {}


def test_alert_once_per_band_then_more_urgent():
    alerts, st = core.due([item(20)], {}, LEAD, NOW)
    assert len(alerts) == 1
    alerts, st = core.due([item(19)], st, LEAD, NOW)      # same band, silent
    assert alerts == []
    alerts, st = core.due([item(10)], st, LEAD, NOW)      # more urgent band, alerts
    assert len(alerts) == 1


def test_renewal_resets():
    _, st = core.due([item(5)], {}, LEAD, NOW)
    _, st = core.due([item(400)], st, LEAD, NOW)          # renewed far ahead
    assert st == {}
    alerts, _ = core.due([item(5)], st, LEAD, NOW)        # next cycle alerts again
    assert len(alerts) == 1


def test_expired_alerts():
    alerts, _ = core.due([item(-1)], {}, LEAD, NOW)
    assert alerts[0][1] == -1


def test_parse_gpg():
    sample = "tru::1:1:1:0:3:1:5\npub:u:255:22:ABCDEF0123456789:1700000000:1900000000::u:::scESC:::::ed25519:::0:\n" \
             "fpr:::::::::AAAA:\nuid:u::::1700000000::HASH::Name <a@b>::::::::::0:\n" \
             "sub:u:255:18:1122334455667788:1700000000::::::e:::::cv25519::\n"
    items = checks.parse_gpg(sample)
    assert [i.name for i in items] == ["pub 23456789"]    # subkey without expiry skipped
