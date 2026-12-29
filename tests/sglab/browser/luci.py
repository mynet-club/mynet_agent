#!/usr/bin/env python3
"""Run the smart-gateway scenario through the real OpenWrt LuCI page."""
import os
import re
from playwright.sync_api import sync_playwright, expect

BASE = os.environ['MYNET_LUCI_URL'].rstrip('/')
DEVICES = ('192.168.99.11', '192.168.99.12')
ROUND = os.environ.get('MYNET_SMART_GATEWAY_ROUND', 'vm')

def option_label(select, suffix):
    labels = [x.strip() for x in select.locator('option').all_text_contents()]
    matches = [x for x in labels if x.endswith(suffix)]
    assert len(matches) == 1, f'expected one option ending in {suffix!r}, got {matches}'
    return matches[0]

def run(page):
    page.goto(BASE, wait_until='domcontentloaded', timeout=30000)
    username = page.locator('input[name="luci_username"]')
    if username.count():
        username.fill('root')
        page.locator('input[name="luci_password"]').fill('')
        page.get_by_role('button', name='Log in').click()
    expect(page.get_by_role('heading', name='Smart Gateway')).to_be_visible(timeout=30000)

    enabled = page.locator('label').filter(has_text='Enable smart routing').locator('input[type="checkbox"]')
    if not enabled.is_checked():
        enabled.check()

    # Expand the existing editor, then address the two appended policy rows.
    page.get_by_text('Access policies and exits', exact=True).click()
    page.get_by_role('button', name='Add access policy').click()
    page.get_by_role('button', name='Add access policy').click()
    scopes = page.get_by_label('Access scope')
    scopes.nth(3).select_option(label='All external traffic')
    scopes.nth(4).select_option(label='All external traffic')
    exits = page.get_by_label('Exit')
    exits.nth(1).select_option(value='2')
    exits.nth(2).select_option(value='3')

    page.get_by_role('button', name='Add device group').click()
    group_name = 'ui-isolated-' + ROUND
    page.get_by_label('Group name').fill(group_name)
    group_policy = page.get_by_label('Group policy')
    group_policy.select_option(label=option_label(group_policy, '· 2'))

    for index, address in enumerate(DEVICES):
        row = page.locator('strong').filter(has_text=address).locator('xpath=..')
        expect(row).to_have_count(1)
        row.get_by_label('Group').select_option(label=group_name)
        if index == 1:
            override = row.get_by_label('Device override')
            override.select_option(label=option_label(override, '· 3'))

    page.get_by_role('button', name='Preview changes').click()
    plan = page.locator('.cbi-section').filter(has_text='Affected devices')
    expect(plan).to_contain_text('192.168.99.11', timeout=30000)
    expect(plan).to_contain_text('192.168.99.12', timeout=30000)
    expect(plan).to_contain_text(re.compile(r'Group.*All external traffic.*2'), timeout=30000)
    expect(plan).to_contain_text(re.compile(r'Device override.*All external traffic.*3'), timeout=30000)
    page.get_by_role('button', name='Start trial').click()
    expect(page.get_by_text('Trial in progress', exact=True)).to_be_visible(timeout=30000)
    page.get_by_role('button', name='Restore now').click()
    expect(page.get_by_text('Trial in progress', exact=True)).to_have_count(0, timeout=30000)
    page.get_by_role('button', name='Refresh').click()
    expect(page.get_by_text('Trial in progress', exact=True)).to_have_count(0, timeout=30000)
    expect(page.locator('label').filter(has_text='Enable smart routing').locator('input[type="checkbox"]')).not_to_be_checked()
    assert page.get_by_label('Group name').count() == 0, 'group remained after restore'

def main():
    with sync_playwright() as pw:
        browser = pw.chromium.launch(headless=True)
        page = browser.new_page()
        run(page)
        browser.close()

if __name__ == '__main__':
    main()
