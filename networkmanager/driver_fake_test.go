package networkmanager

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"strconv"
)

type fakeIPCommandRunner struct {
	nextIndex int
	links map[string]managedIPLinkRecord
	addresses map[string][]ipAddressInfoRecord
	routes4 []ipRouteRecord
	routes6 []ipRouteRecord
	rules4 []ipRuleRecord
	rules6 []ipRuleRecord
	calls [][]string
	failAlias bool
	failLinkDelete bool
}

func newFakeIPCommandRunner()*fakeIPCommandRunner{
	return &fakeIPCommandRunner{
		nextIndex:10,
		links:map[string]managedIPLinkRecord{
			"lo":{Index:1,Name:"lo",MTU:65536,Flags:[]string{"LOOPBACK","UP"}},
		},
		addresses:make(map[string][]ipAddressInfoRecord),
		routes4:[]ipRouteRecord{},routes6:[]ipRouteRecord{},
		rules4:[]ipRuleRecord{},rules6:[]ipRuleRecord{},
	}
}

func (r *fakeIPCommandRunner) LookPath(name string)(string,error){
	if name!="ip"{return "",fmt.Errorf("not found: %s",name)}
	return "/sbin/ip",nil
}

func (r *fakeIPCommandRunner) Run(_ context.Context,_ string,args ...string)([]byte,error){
	r.calls=append(r.calls,append([]string(nil),args...))
	if len(args)==0{return nil,fmt.Errorf("empty iproute2 args")}
	switch args[0]{
	case "-j":
		return r.runJSON(args[1:])
	case "-4","-6":
		family:=4
		if args[0]=="-6"{family=6}
		return r.runFamily(family,args[1:])
	case "link":
		return r.runLink(args[1:])
	case "address":
		return r.runAddress(args[1:])
	default:
		return nil,fmt.Errorf("unexpected iproute2 command: %v",args)
	}
}

func (r *fakeIPCommandRunner) runJSON(args []string)([]byte,error){
	if len(args)>=3&&args[0]=="-d"&&args[1]=="link"&&args[2]=="show"{
		if len(args)==3{return marshalFake(r.linkList())}
		if len(args)==5&&args[3]=="dev"{
			record,ok:=r.links[args[4]]
			if !ok{return nil,fmt.Errorf("Cannot find device %q",args[4])}
			return marshalFake([]managedIPLinkRecord{record})
		}
	}
	if len(args)==4&&args[0]=="address"&&args[1]=="show"&&args[2]=="dev"{
		name:=args[3]
		return marshalFake([]ipAddressLinkRecord{{Name:name,Addresses:r.addresses[name]}})
	}
	if len(args)==4&&args[0]=="link"&&args[1]=="show"&&args[2]=="master"{
		members:=make([]managedIPLinkRecord,0)
		for _,record:=range r.links{if record.Master==args[3]{members=append(members,record)}}
		return marshalFake(members)
	}
	return nil,fmt.Errorf("unexpected JSON iproute2 command: %v",args)
}

func (r *fakeIPCommandRunner) runFamily(family int,args []string)([]byte,error){
	if len(args)>0&&args[0]=="-N"{args=args[1:]}
	if len(args)>=5&&args[0]=="-j"&&args[1]=="route"&&args[2]=="show"&&args[3]=="table"&&args[4]=="all"{
		if family==4{return marshalFake(r.routes4)}
		return marshalFake(r.routes6)
	}
	if len(args)==3&&args[0]=="-j"&&args[1]=="rule"&&args[2]=="show"{
		if family==4{return marshalFake(r.rules4)}
		return marshalFake(r.rules6)
	}
	if len(args)>=4&&args[0]=="route"&&(args[1]=="replace"||args[1]=="del"){
		return r.mutateRoute(family,args[1],args[2],args[3:])
	}
	if len(args)>=4&&args[0]=="rule"&&(args[1]=="add"||args[1]=="del"){
		return r.mutateRule(family,args[1],args[2:])
	}
	return nil,fmt.Errorf("unexpected family iproute2 command: %v",args)
}

func (r *fakeIPCommandRunner) runLink(args []string)([]byte,error){
	if len(args)>=4&&args[0]=="add"{
		name:=""
		parent:=""
		kind:=""
		vlanID:=0
		for i:=1;i<len(args);i++{
			switch args[i]{
			case "name":if i+1<len(args){name=args[i+1];i++}
			case "link":if i+1<len(args){parent=args[i+1];i++}
			case "type":if i+1<len(args){kind=args[i+1];i++}
			case "id":if i+1<len(args){vlanID,_=strconv.Atoi(args[i+1]);i++}
			}
		}
		if name==""||kind==""{return nil,fmt.Errorf("invalid link add args: %v",args)}
		if _,exists:=r.links[name];exists{return nil,fmt.Errorf("File exists")}
		r.nextIndex++
		record:=managedIPLinkRecord{Index:r.nextIndex,Name:name,MTU:1500,Flags:[]string{},Parent:parent,Info:ipLinkInfo{Kind:kind}}
		if kind=="vlan"{record.Info.Data.ID=&vlanID}
		r.links[name]=record
		return []byte(""),nil
	}
	if len(args)>=2&&args[0]=="delete"&&args[1]=="dev"{
		name:=args[2]
		if r.failLinkDelete{return nil,fmt.Errorf("simulated link cleanup failure")}
		if _,ok:=r.links[name];!ok{return nil,fmt.Errorf("Cannot find device %q",name)}
		delete(r.links,name);delete(r.addresses,name)
		for i:=0;i<len(r.routes4);{
			if r.routes4[i].Dev==name{r.routes4=append(r.routes4[:i],r.routes4[i+1:]...)}else{i++}
		}
		for i:=0;i<len(r.routes6);{
			if r.routes6[i].Dev==name{r.routes6=append(r.routes6[:i],r.routes6[i+1:]...)}else{i++}
		}
		return []byte(""),nil
	}
	if len(args)>=4&&args[0]=="set"&&args[1]=="dev"{
		name:=args[2];record,ok:=r.links[name]
		if !ok{return nil,fmt.Errorf("Cannot find device %q",name)}
		switch args[3]{
		case "alias":
			if r.failAlias{return nil,fmt.Errorf("simulated alias assignment failure")}
			record.Alias=args[4]
		case "mtu":
			value,err:=strconv.Atoi(args[4]);if err!=nil{return nil,err};record.MTU=value
		case "up":
			record.Flags=appendUniqueString(record.Flags,"UP")
		case "down":
			record.Flags=removeString(record.Flags,"UP")
		default:return nil,fmt.Errorf("unsupported link set args: %v",args)
		}
		r.links[name]=record
		return []byte(""),nil
	}
	return nil,fmt.Errorf("unsupported link command: %v",args)
}

func (r *fakeIPCommandRunner) runAddress(args []string)([]byte,error){
	if len(args)>=5&&(args[0]=="replace"||args[0]=="del"){
		prefix:=args[1];name:=args[3]
		if _,ok:=r.links[name];!ok{return nil,fmt.Errorf("Cannot find device %q",name)}
		if args[0]=="del"{
			for i:=0;i<len(r.addresses[name]);i++{
				item:=r.addresses[name][i]
				if netipPrefix(item)==prefix{r.addresses[name]=append(r.addresses[name][:i],r.addresses[name][i+1:]...);break}
			}
			return []byte(""),nil
		}
		address,err:=netip.ParsePrefix(prefix);if err!=nil{return nil,err}
		for _,item:=range r.addresses[name]{if netipPrefix(item)==prefix{return []byte(""),nil}}
		r.addresses[name]=append(r.addresses[name],ipAddressInfoRecord{Family:"inet",Local:address.Addr().String(),PrefixLen:address.Bits()})
		return []byte(""),nil
	}
	return nil,fmt.Errorf("unsupported address command: %v",args)
}

func netipPrefix(item ipAddressInfoRecord)string{return fmt.Sprintf("%s/%d",item.Local,item.PrefixLen)}

func (r *fakeIPCommandRunner) mutateRoute(family int,action,destination string,args []string)([]byte,error){
	var table,metric int
	var protocol,dev,gateway string
	for i:=0;i<len(args);i++{
		if i+1>=len(args){break}
		switch args[i]{
		case "table":table,_=strconv.Atoi(args[i+1]);i++
		case "proto":protocol=args[i+1];i++
		case "metric":metric,_=strconv.Atoi(args[i+1]);i++
		case "dev":dev=args[i+1];i++
		case "via":gateway=args[i+1];i++
		}
	}
	list:=&r.routes4;if family==6{list=&r.routes6}
	key:=fmt.Sprintf("%d|%s|%d",table,destination,metric)
	for i,item:=range *list{
		if fmt.Sprintf("%d|%s|%d",parseJSONInt(item.Table),item.Dst,item.Metric)==key{
			if action=="del"{*list=append((*list)[:i],(*list)[i+1:]...);return []byte(""),nil}
			(*list)[i]=ipRouteRecord{Dst:destination,Gateway:gateway,Dev:dev,Protocol:protocol,Table:json.RawMessage(strconv.Itoa(table)),Metric:metric,Scope:scopeForFakeRoute(gateway),Type:"unicast"}
			return []byte(""),nil
		}
	}
	if action=="del"{return nil,fmt.Errorf("RTNETLINK answers: No such process")}
	if dev==""||table==0||protocol==""{return nil,fmt.Errorf("incomplete route args: %v",args)}
	*list=append(*list,ipRouteRecord{Dst:destination,Gateway:gateway,Dev:dev,Protocol:protocol,Table:json.RawMessage(strconv.Itoa(table)),Metric:metric,Scope:scopeForFakeRoute(gateway),Type:"unicast"})
	return []byte(""),nil
}

func (r *fakeIPCommandRunner) mutateRule(family int,action string,args []string)([]byte,error){
	var priority,table int
	var source,destination,mark,iif,oif string
	for i:=0;i<len(args);i++{
		switch args[i]{
		case "priority","table","from","to","fwmark","iif","oif":
			if i+1>=len(args){break}
			switch args[i]{case "priority":priority,_=strconv.Atoi(args[i+1]);case "table":table,_=strconv.Atoi(args[i+1]);case "from":source=args[i+1];case "to":destination=args[i+1];case "fwmark":mark=args[i+1];case "iif":iif=args[i+1];case "oif":oif=args[i+1]}
			i++
		}
	}
	item:=ipRuleRecord{Priority:json.RawMessage(strconv.Itoa(priority)),Table:json.RawMessage(strconv.Itoa(table)),Src:source,Dst:destination,FwMark:json.RawMessage(strconv.Quote(mark)),IIF:iif,OIF:oif}
	list:=&r.rules4;if family==6{list=&r.rules6}
	for i,existing:=range *list{
		if parseJSONInt(existing.Priority)==priority{
			if action=="del"{*list=append((*list)[:i],(*list)[i+1:]...);return []byte(""),nil}
			(*list)[i]=item;return []byte(""),nil
		}
	}
	if action=="del"{return nil,fmt.Errorf("RTNETLINK answers: No such process")}
	*list=append(*list,item)
	return []byte(""),nil
}

func (r *fakeIPCommandRunner) linkList()[]managedIPLinkRecord{
	out:=make([]managedIPLinkRecord,0,len(r.links))
	for _,item:=range r.links{out=append(out,item)}
	return out
}

func marshalFake(value any)([]byte,error){return json.Marshal(value)}
func appendUniqueString(items []string,value string)[]string{for _,item:=range items{if item==value{return items}};return append(items,value)}
func removeString(items []string,value string)[]string{out:=items[:0];for _,item:=range items{if item!=value{out=append(out,item)}};return out}
func scopeForFakeRoute(gateway string)string{if gateway==""{return "link"};return "global"}
