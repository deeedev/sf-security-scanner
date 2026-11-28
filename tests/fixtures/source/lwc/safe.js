import { LightningElement } from 'lwc';

export default class Safe extends LightningElement {
    renderSafe(value) {
        // this.template.querySelector('div').innerHTML = value;
        const label = 'innerHTML';
        this.template.querySelector('div').textContent = value;
        return label;
    }
}
