#!/usr/bin/env python3
"""Drive the real LocalSmartGatewayPage in an isolated Quasar mount.

The only state-changing operations are the page's preview, trial and revert
actions. Each round must return to the initial state before the next starts.
No credentials or response bodies are written to disk.
"""
import os
import time
from playwright.sync_api import sync_playwright, expect

BASE = os.environ.get('MYNET_SMART_GATEWAY_UI', 'http://127.0.0.1:5197')
DEVICES = ('192.168.99.11', '192.168.99.12')
ROUND_NAME = os.environ.get('MYNET_SMART_GATEWAY_ROUND', 'linux')

def choose(page, label, option, nth=0):
    page.get_by_role('combobox', name=label).nth(nth).click()
    page.get_by_role('option', name=option, exact=True).click()

def wait_idle(page):
    expect(page.locator('.q-linear-progress')).to_have_count(0, timeout=30000)

def read_state(page):
    result = page.evaluate("async () => (await fetch('/api/v1/smart-gateway/state')).json()")
    assert result.get('success') and isinstance(result.get('data'), dict), 'state API failed'
    return result['data']

def select_exit(page, nth, node_id):
    state = read_state(page)
    exit_node = next((e for e in state.get('exits', []) if str(e.get('node_id')) == str(node_id) and e.get('enabled')), None)
    assert exit_node, f'expected enabled exit node {node_id} missing from state'
    label = ' · '.join(str(v) for v in (exit_node.get('via'), exit_node.get('node_id')) if v)
    page.get_by_role('combobox', name='出口').nth(nth).click()
    page.get_by_role('option', name=label, exact=True).click()

def run_round(page, round_name, baseline):
    assert not baseline.get('trial'), 'initial API state already has an active trial'
    device_ids = {}
    for address in DEVICES:
        found = [d['device_id'] for d in baseline.get('devices', []) if address in (d.get('addresses') or [])]
        assert len(found) == 1, f'expected exactly one device for {address}, got {len(found)}'
        device_ids[address] = found[0]
    page.get_by_role('button', name='刷新').click()
    wait_idle(page)
    expect(page.get_by_text('智能网关', exact=True).first).to_be_visible()

    # Enable the feature through the actual toggle.
    toggle = page.get_by_role('switch', name='智能分流')
    if toggle.get_attribute('aria-checked') != 'true':
        toggle.click()

    # Expand the real editor before adding two separate policies.
    page.get_by_text('设置访问范围和指定出口', exact=True).click()
    page.get_by_role('button', name='新增方案').click()
    page.get_by_role('button', name='新增方案').click()
    # The component renders policies in intent order. Existing local/smart/deny
    # rows occupy indices 0-2, so the two newly added rows are 3 and 4.
    choose(page, '访问范围', '全部外网走网关', 3)
    select_exit(page, 1, '2')
    choose(page, '访问范围', '全部外网走网关', 4)
    select_exit(page, 2, '3')

    # Add one group and assign both real VM addresses to it.
    page.get_by_role('button', name='新建组').click()
    group_name = f'ui-isolated-{round_name}'
    page.get_by_role('textbox', name='组名称').fill(group_name)
    group_row = page.get_by_role('textbox', name='组名称').locator("xpath=ancestor::div[contains(@class,'q-col-gutter-sm')][1]")
    group_row.get_by_role('combobox').click()
    page.get_by_role('option', name='全部外网走网关 · 2', exact=True).click()

    for idx, address in enumerate(DEVICES):
        row = page.locator('main .row.items-center.q-col-gutter-sm.q-py-sm').filter(has_text=address)
        expect(row).to_have_count(1)
        choose_in_row = row.get_by_role('combobox')
        choose_in_row.nth(0).click()
        page.get_by_role('option', name=group_name, exact=True).click()
        if idx == 1:
            choose_in_row.nth(1).click()
            page.get_by_role('option', name='全部外网走网关 · 3', exact=True).click()

    # Preview, assert both devices are affected, then trial and immediately revert.
    with page.expect_response(lambda r: r.url.endswith('/smart-gateway/plan') and r.request.method == 'POST', timeout=30000) as plan_response:
        page.get_by_role('button', name='预览更改').click()
    wait_idle(page)
    expect(page.get_by_text('预计影响 2 台设备', exact=True)).to_be_visible(timeout=30000)
    plan_envelope = plan_response.value.json()
    assert plan_envelope.get('success'), 'plan API returned failure'
    plan_data = plan_envelope['data']
    effective = plan_data.get('effective', {})
    expected = {device_ids[DEVICES[0]]: ('group', '2'), device_ids[DEVICES[1]]: ('device', '3')}
    for device_id, (source, exit_id) in expected.items():
        item = effective.get(device_id)
        assert item, f'plan omitted expected device {device_id}'
        assert item.get('source') == source, f'{device_id} source mismatch: {item.get("source")}'
        policy = item.get('policy') or {}
        assert policy.get('scope') == 'all_external', f'{device_id} scope mismatch: {policy.get("scope")}'
        assert str((policy.get('exit') or {}).get('node_id')) == exit_id, f'{device_id} exit mismatch'
    page.get_by_role('button', name='开始试用').click()
    wait_idle(page)
    expect(page.get_by_text('正在试用', exact=False)).to_be_visible(timeout=30000)
    page.get_by_role('button', name='立即恢复').click()
    wait_idle(page)
    expect(page.get_by_text('正在试用', exact=False)).to_have_count(0, timeout=30000)
    restored = read_state(page)
    assert not restored.get('trial'), 'trial remains active after revert'
    assert restored.get('intent') == baseline.get('intent'), 'intent differs from the initial state after revert'

def main():
    with sync_playwright() as pw:
        browser = pw.chromium.launch(headless=True)
        page = browser.new_page()
        page.goto(BASE, wait_until='networkidle')
        expect(page.get_by_text('智能网关', exact=True).first).to_be_visible(timeout=30000)
        baseline = read_state(page)
        run_round(page, ROUND_NAME, baseline)
        browser.close()

if __name__ == '__main__':
    main()
