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
    document.getElementById('orderId')!.innerHTML = id
    document.getElementById('orderNote')!.textContent = note
  }
}
