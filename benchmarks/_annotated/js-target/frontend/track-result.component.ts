import { Component, type OnInit } from '@angular/core'
import { ActivatedRoute } from '@angular/router'

@Component({
  selector: 'app-track-result',
  template: '<p>Order <code id="orderId"></code> <span id="orderNote"></span></p>'
})
export class TrackResultComponent implements OnInit {
  constructor (private readonly route: ActivatedRoute) {}

  ngOnInit (): void {
    const { id, note } = this.route.snapshot.queryParams
    document.getElementById('orderId')!.innerHTML = id // GT:JS-XSS-03|vuln|CWE-79|taint|angular,destructuring,dom-sink
    document.getElementById('orderNote')!.textContent = note // GT:JS-XSS-S3|safe|CWE-79|text-content|angular,destructuring,dom-sink
  }
}
