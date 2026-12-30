import { chromium } from '@playwright/test'
import { testRouteWalk } from '../../test/fixtures/route-walk.mjs'

testRouteWalk(chromium, 'devices and settings')
