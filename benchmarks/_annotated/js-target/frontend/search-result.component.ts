import { Component, type OnInit } from '@angular/core'
import { DomSanitizer, type SafeHtml } from '@angular/platform-browser'
import { ActivatedRoute } from '@angular/router'

@Component({
  selector: 'app-search-result',
  template: '<h2>Results for <span [innerHTML]="searchValue"></span></h2>'
})
export class SearchResultComponent implements OnInit {
  public searchValue?: SafeHtml

  constructor (private readonly route: ActivatedRoute, private readonly sanitizer: DomSanitizer) {}

  ngOnInit (): void {
    this.route.queryParams.subscribe((params) => {
      const queryParam: string = params.q
      this.searchValue = this.sanitizer.bypassSecurityTrustHtml(queryParam) // GT:JS-XSS-02|vuln|CWE-79|taint|angular,callback,decorators
    })
  }
}
