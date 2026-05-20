let total=0;
let count=0;
 function addToCart(name,price)
 {
    let cartlist=document.getElementById("cartlist");
    let li=document.createElement("li");
    li.textContent=name +"-RS."+price;
    cartlist.appendChild(li);
     
    total+=price;
    count++;

    document.getElementById("cartcount").textContent="CART:"+count+"  ITEMS";
    document.getElementById("total").textContent="TOTAL: "+total;
 }