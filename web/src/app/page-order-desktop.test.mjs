import { chromium } from '@playwright/test'
import { testPageOrder } from '../../test/fixtures/page-order.mjs'

testPageOrder(chromium, 1440)
