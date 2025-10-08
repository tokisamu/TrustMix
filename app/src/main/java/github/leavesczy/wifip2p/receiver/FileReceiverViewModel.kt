package github.leavesczy.wifip2p.receiver

import android.app.Application
import android.bluetooth.BluetoothDevice
import android.content.Context
import android.util.Log
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import github.leavesczy.wifip2p.ECC
import github.leavesczy.wifip2p.ElGamel
import github.leavesczy.wifip2p.FinitePrimeField
import github.leavesczy.wifip2p.Point
import github.leavesczy.wifip2p.PrimeCurve
import github.leavesczy.wifip2p.SecretShare
import github.leavesczy.wifip2p.common.Constants
import github.leavesczy.wifip2p.common.FileTransfer
import github.leavesczy.wifip2p.common.FileTransferViewState
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.async
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.withContext
import java.io.File
import java.io.FileOutputStream
import java.io.InputStream
import java.io.ObjectInputStream
import java.io.OutputStream
import java.math.BigInteger
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.security.SecureRandom
import java.time.LocalDate
import java.util.Date
import java.util.UUID
import kotlin.math.max
import kotlin.math.min
import kotlin.random.Random

/**
 * @Author: CZY
 * @Date: 2022/9/26 14:18
 * @Desc:
 */
class FileReceiverViewModel(context: Application) : AndroidViewModel(context) {

    private val _fileTransferViewState = MutableSharedFlow<FileTransferViewState>()

    val fileTransferViewState: SharedFlow<FileTransferViewState>
        get() = _fileTransferViewState
    private var port = 1995;
    private var maxIndex = 0;
    private var bluetoothSockets: ArrayList<OutputStream> = ArrayList<OutputStream>()
    var messageString = arrayOf("","","","","","","","","","");
    var messageString2 = arrayOf("","","","","","","","","","");
    private var connectedDeviceCnt = 0;
    private var previousSender = 0;
    private var mutexOutputing = arrayOf(Mutex(),Mutex(),Mutex(),Mutex(),Mutex(),Mutex(),Mutex(),Mutex(),Mutex(),Mutex())
    private var mutexReceiving = Mutex()
    private var isOutputing = arrayOf(0,0,0,0,0,0,0,0,0,0)
    private var finishedReceive = arrayOf(0,0,0,0,0,0,0,0,0,0)
    private var roundCnt = arrayOf(0,0,0,0,0,0,0,0,0,0)
    private var receivedRoundResult = arrayOf(0,0,0,0,0,0,0,0,0,0)
    private var isConnected = false
    private var groupPrivateKey: ArrayList<BigInteger>  = ArrayList<BigInteger>()
    private var myShares: ArrayList<Array<SecretShare>> = ArrayList<Array<SecretShare>>()
    private var mySecret: ArrayList<BigInteger> = ArrayList<BigInteger>()
    private var myGroupPublicKey: ArrayList<Point> =  ArrayList<Point>()
    private var collectedPublicKey: ArrayList<Point> = ArrayList<Point>()
    private var collectedShares: ArrayList<Array<BigInteger>> = ArrayList<Array<BigInteger>>()
    private var setUpStage = 0;
    private var myGroupNum = 1;
    private var tempDeviceID = 0;
    var current_stage = arrayOf(-1,-1,-1,-1,-1,-1,-1,-1,-1,-1)
    var locked = arrayOf(0,0,0,0,0,0,0,0,0,0)
    private var received = arrayOf(0,0,0,0,0,0,0,0,0,0)
    var messages = ArrayList<ArrayList<Array<Point>>>();
    var messages2 = ArrayList<ArrayList<Array<Point>>>();
    private var numMember = arrayOf(1, 1, 1, 1, 1)
    private var groupOrder = arrayOf(0, 1, 2, 3, 4,5,6,7,8,9,10)
    private var storedDevices: ArrayList<BluetoothDevice>? = null
    private var myGroupID = 1
    private var parentDevice: BluetoothDevice? = null
    private var myGroupNumMember = 1;
    private var myGroupIndex = 0;
    private var socket:Socket = Socket();
    private var myGroupPrivateKey: ArrayList<BigInteger>  = ArrayList<BigInteger>()
    private var testGroupPrivateKey: ArrayList<ArrayList<BigInteger>>  = ArrayList<ArrayList<BigInteger>>()
    val ElGamel =  ElGamel();
    //Log.d("shenyu", ElGamel.generator.toString());
    //val hahaPriKey = ElGamel.random;
    //val hahaPubKey = ElGamel.getPuk(hahaPriKey);
    /*
    val p192 = BigInteger("6277101735386680763835789423207666416083908700390324961279")
    val z192 = FinitePrimeField(p192)
    val b192 = BigInteger("64210519e59c80e70fa7e9ab72243049feb8deecc146b9b1", 16)
    val E192 = PrimeCurve(z192, BigInteger.valueOf(-3), b192, 256)
    val B192: Point = E192.getPoint(BigInteger("188DA80EB03090F67CBF20EB43A18800F4FF0AFD82FF1012", 16))
    val n192 = BigInteger("6277101735386680763835789423176059013767194773182842284081")

     */

    //P256 curve
    val p192 = BigInteger("115792089210356248762697446949407573530086143415290314195533631308867097853951")
    val z192 = FinitePrimeField(p192)
    val b192 = BigInteger("5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b", 16)
    val E192 = PrimeCurve(z192, BigInteger.valueOf(-3), b192, 256)
    val B192: Point = E192.getPoint(BigInteger("6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296", 16))
    val n192 = BigInteger("115792089210356248762697446949407573529996955224135760342422259061068512044369")
    val k192 = ECC.ECDHPhase1(E192, B192, n192)
    val E = E192;
    val prime = n192;
    val B = B192;
    val h = E.getH()?.toLong()?.let { BigInteger.valueOf(it) }
    private val MY_UUID: UUID = UUID.fromString("00001101-0000-1000-8000-00805F9B34FB")
    val maxM: BigInteger = E.getP().getP().divide(h).subtract(BigInteger.ONE)
    private val _log = MutableSharedFlow<String>()
    private var initialized2 = 0;
    private var socketCnt = 0;

    val log: SharedFlow<String>
        get() = _log

    private var fileReceiverJob: Job? = null
    fun init()
    {
        var socket = Socket()
    }
    suspend fun MultithreadElGamalShuffle(
        P: PrimeCurve,
        B: Point,
        VWs: ArrayList<Array<Point>>,
        Pd: Point
    ): ArrayList<Array<Point>> {
        val value = viewModelScope.async { // creates worker thread
            var len = VWs.size
            for(VW in VWs) {
                viewModelScope.launch {
                    var start = 0;
                    var V = VW[0]
                    var W = VW[1]
                    val r = ECC.randomBigInteger()
                    V = P.sum(P.mul(B, r), V)
                    val rPd = P.mul(Pd, r)
                    W = P.sum(W, rPd)
                    VW[0] = V
                    VW[1] = W
                }
            }
        }
        value.await()
        return VWs
    }
    fun sendMessage(message: String, m1: ArrayList<Array<Point>>, m2: ArrayList<Array<Point>>,pkpkid: Int,pkpkindex: Int,threadID: Int) {
        viewModelScope.launch(context = Dispatchers.IO){
            if(message=="sendShuffledMessages"||message.contains("sendDecryptMessages"))
            {
                var randdelay = 100 +threadID%5*100+threadID%5*10+threadID%5
                var k = pkpkindex-1;
                Log.d("xinyan","is waiting "+k)
                mutexOutputing[k].lock();
                /*
                while(isOutputing[k]!=0)
                {

                }
                isOutputing[k] = threadID+1;
                var current = Date().time
                while(Date().time-current<randdelay)
                {

                }
                current = Date().time
                while(isOutputing[k]!=threadID+1)
                {
                    while(isOutputing[k]!=0)
                    {
                    }
                    isOutputing[k] = threadID+1;
                }
                current = Date().time
                while(Date().time-current<randdelay)
                {

                }
                current = Date().time
                while(isOutputing[k]!=threadID+1)
                {
                    while(isOutputing[k]!=0)
                    {
                    }
                    isOutputing[k] = threadID+1;
                }
                current = Date().time
                while(Date().time-current<randdelay)
                {

                }
                current = Date().time
                while(isOutputing[k]!=threadID+1)
                {
                    while(isOutputing[k]!=0)
                    {
                    }
                    isOutputing[k] = threadID+1;
                }
                while(isOutputing[k]!=threadID+1)
                {
                    while(isOutputing[k]!=0)
                    {
                    }
                    isOutputing[k] = threadID+1;
                }
                while(isOutputing[k]!=threadID+1)
                {
                    while(isOutputing[k]!=0)
                    {
                    }
                    isOutputing[k] = threadID+1;
                }
                while(isOutputing[k]!=threadID+1)
                {
                    while(isOutputing[k]!=0)
                    {
                    }
                    isOutputing[k] = threadID+1;
                }
                while(isOutputing[k]!=threadID+1)
                {
                    while(isOutputing[k]!=0)
                    {
                    }
                    isOutputing[k] = threadID+1;
                }
                while(isOutputing[k]!=threadID+1)
                {
                    while(isOutputing[k]!=0)
                    {
                    }
                    isOutputing[k] = threadID+1;
                }
                while(isOutputing[k]!=threadID+1)
                {
                    while(isOutputing[k]!=0)
                    {
                    }
                    isOutputing[k] = threadID+1;
                }
                */
                Log.d("xinyan","finished waiting "+k)}
            if (initialized2 == 0) {
                //need change
                for(i in 0..20){
                    messages.add(ArrayList<Array<Point>>())
                    messages2.add(ArrayList<Array<Point>>())
                }
                connectedDeviceCnt = socketCnt;
                numMember[myGroupID] = socketCnt+1;
                myGroupNum = socketCnt+1;
                myGroupNum = 5;
                for (i in 0..myGroupNum - 1) {
                    groupOrder[i] = (myGroupIndex + myGroupNum) % myGroupNum
                }
                //need change
                initialized2 = 1;
                val CERTAINTY = 256
                val random = SecureRandom()
                val prime = n192;
                if (collectedShares.size < 100) {
                    for (i in 0..99) {
                        myGroupPublicKey.add(Point(BigInteger("0"), BigInteger("0"), 0))
                        collectedShares.add(arrayOf(BigInteger((i + 1).toString())))
                        myGroupPrivateKey.add(BigInteger((i).toString()))
                        groupPrivateKey.add(BigInteger((i).toString()))
                    }
                }
                var stringToSend = "1"
                stringToSend += BigInteger(myGroupIndex.toString())
                /*
                var encoded1: Array<Point> =
                    ECC.ElGamalEnc(E, m, B, myGroupPublicKey[1])
                encoded1[0] = E.sum(encoded1[0],encoded2[0])
                encoded1[1] = E.sum(encoded1[1],encoded2[1])
                encoded1 = ECC.ElPartDec(
                    E,
                    B,
                    encoded1,
                    testGroupPrivateKey[0][1]
                )
                encoded1 = ECC.ElPartDec(
                    E,
                    B,
                    encoded1,
                    testGroupPrivateKey[1][1]
                )
                encoded1 = ECC.ElPartDec(
                    E,
                    B,
                    encoded1,
                    testGroupPrivateKey[2][1]
                )
                encoded1 = ECC.ElPartDec(
                    E,
                    B,
                    encoded1,
                    testGroupPrivateKey[3][1]
                )
                var plain = ECC.ElGamalDec(
                    E,
                    B,
                    arrayOf(
                        (encoded1[0]),
                        (encoded1[1])
                    ),
                    testGroupPrivateKey[4][1]
                )
                log{"test result "+" "+plain.toString()}


                 */
                for (i in 0..numMember[myGroupID] - 1) {
                    if(i==0) {
                        stringToSend = "1"
                        stringToSend += BigInteger(myGroupIndex.toString())
                    }
                    else
                        stringToSend = ""
                    stringToSend += "!"
                    var newKey = ECC.ECDHPhase1(E192, B192, n192);
                    for (j in 0..numMember[myGroupID] - 1)
                        collectedPublicKey.add(newKey.publicKey)
                    collectedPublicKey.set(i * myGroupNum + myGroupIndex, newKey.publicKey)
                    var newSecret = newKey.privateKey
                    //need change
                    var newShares: Array<SecretShare> =
                        ECC.split(newSecret, 5, 5, prime, random)
                    myShares.add(newShares)
                    mySecret.add(newKey.privateKey)
                    var sendToArray =
                        Array<BigInteger>(0) { BigInteger(myGroupIndex.toString()) }
                    //need change
                    for (j in 1..5)
                        sendToArray += newShares[j - 1].share
                    collectedShares.set(myGroupNum * i + myGroupIndex, sendToArray)
                    stringToSend += sendToArray.contentToString();
                    setUpStage = 1;
                    if(i==numMember[myGroupID]-1)
                        stringToSend+="?"
                    if (myGroupIndex == 0) {
                        for (k in 0..socketCnt - 1) {
                            val outputStream: OutputStream =
                                bluetoothSockets[k]
                            outputStream.write(stringToSend.toByteArray())
                        }
                    } else {
                        val outputStream: OutputStream = socket.outputStream
                        //should encrypt for each user but simplified here
                        outputStream.write(stringToSend.toByteArray())
                    }
                }
                /*
                var testPublicKey = collectedPublicKey
                var testShares = collectedShares
                for(i in 0..999) {
                    collectedPublicKey.add(ECC.ECDHPhase1(E192, B192, n192).publicKey)
                }
                for(i in 0..4)
                {
                    for(j in 0..4)
                    {
                        var newKey = ECC.ECDHPhase1(E192, B192, n192);
                        testPublicKey.set(i * myGroupNum + j, newKey.publicKey)
                        var newSecret = newKey.privateKey
                        myGroupPrivateKey.set(i * myGroupNum + j, newKey.privateKey)
                        var newShares: Array<SecretShare> =
                            ECC.split(newSecret, 5, 5, prime, random)
                        var sendToArray =
                            Array<BigInteger>(0) { BigInteger(myGroupIndex.toString()) }
                        for(k in 0..4) {
                            sendToArray+=newShares[k].share
                        }
                        testShares.set(i * myGroupNum + j,sendToArray)
                    }
                }
                for (i in 0..myGroupNum-1)
                {
                    //Log.d("shenshen3",i.toString())
                    myGroupPublicKey[i] = E.sum(testPublicKey?.get(i*myGroupNum+0),testPublicKey?.get(i*myGroupNum+1))
                    //log("groupKey: "+myGroupPublicKey.toString())
                    var keySize = myGroupNum
                    for (j in 2..keySize-1)
                    {
                        myGroupPublicKey[i] = E.sum(myGroupPublicKey[i],testPublicKey.get(i*myGroupNum+j))
                    }
                    Log.d("shenshen3 "+i,myGroupPublicKey[i].toString())
                    //log{"groupKey: "+myGroupPublicKey[i].toString()}
                    //log{"groupKey: "+collectedShares[i].contentToString()}
                }
                for(k in 0..4)
                {
                    for(i in 0..myGroupNum-1)
                    {
                        var tempShre =  testShares[0+i*myGroupNum][k]+testShares[1+i*myGroupNum][k]
                        for(j in 2..myGroupNum-1)
                        {
                            tempShre+=testShares[j+i*myGroupNum][k]
                        }
                        tempShre = tempShre.mod(prime)
                        //need change
                        groupPrivateKey[i*5+k] = ECC.getPartpri(SecretShare(k,tempShre), prime,k,5);
                        //log{"mygroupprivatekey "+i+" "+groupPrivateKey[i].toString()}
                    }
                }
                var m = ECC.randomBigInteger().mod(maxM)
                var encoded1: Array<Point> =
                    ECC.ElGamalEnc(E, m, B, myGroupPublicKey[1])
                var encoded2: Array<Point> =
                    ECC.ElGamalInverseEnc(E, m, B, myGroupPublicKey[1],maxM)
                encoded1[0] = E.sum(encoded1[0],encoded2[0])
                encoded1[1] = E.sum(encoded1[1],encoded2[1])
                encoded1 = ECC.ElPartDec(
                    E,
                    B,
                    encoded1,
                    groupPrivateKey[5]
                )
                encoded1 = ECC.ElPartDec(
                    E,
                    B,
                    encoded1,
                    groupPrivateKey[1+5]
                )
                encoded1 = ECC.ElPartDec(
                    E,
                    B,
                    encoded1,
                    groupPrivateKey[2+5]
                )
                encoded1 = ECC.ElPartDec(
                    E,
                    B,
                    encoded1,
                    groupPrivateKey[3+5]
                )
                var plain = ECC.ElGamalDec(
                    E,
                    B,
                    arrayOf(
                        (encoded1[0]),
                        (encoded1[1])
                    ),
                    groupPrivateKey[4+5]
                )
                log{"test result "+" "+plain.toString()}
                m = ECC.randomBigInteger().mod(maxM)
                encoded1 =
                    ECC.ElGamalEnc(E, m, B, myGroupPublicKey[1])
                encoded2  =
                    ECC.ElGamalInverseEnc(E, m, B, myGroupPublicKey[1],maxM)
                encoded1[0] = E.sum(encoded1[0],encoded2[0])
                encoded1[1] = E.sum(encoded1[1],encoded2[1])
                encoded1 = ECC.ElPartDec(
                    E,
                    B,
                    encoded1,
                    myGroupPrivateKey[0+5]
                )
                encoded1 = ECC.ElPartDec(
                    E,
                    B,
                    encoded1,
                    myGroupPrivateKey[1+5]
                )
                encoded1 = ECC.ElPartDec(
                    E,
                    B,
                    encoded1,
                    myGroupPrivateKey[2+5]
                )
                encoded1 = ECC.ElPartDec(
                    E,
                    B,
                    encoded1,
                    myGroupPrivateKey[3+5]
                )
                plain = ECC.ElGamalDec(
                    E,
                    B,
                    arrayOf(
                        (encoded1[0]),
                        (encoded1[1])
                    ),
                    myGroupPrivateKey[4+5]
                )
                log{"test result "+" "+plain.toString()}

                 */

            }
            else if(message=="sendtoall")
            {
                for(i in 0..connectedDeviceCnt-1)
                {
                    if(i==previousSender)
                        continue;
                    val outputStream: OutputStream = bluetoothSockets[i]
                    mutexOutputing[i].lock()
                    /*
                    while(isOutputing[i]==1)
                    {

                    }
                    isOutputing[i] = 1
                     */
                    var currentDevice = tempDeviceID
                    if(messageString[currentDevice].contains("!", ignoreCase = true))
                    {
                        var parts = messageString[currentDevice].split('!')
                        for(i in 1..parts.size-1)
                        {
                            if(i==1)
                            {
                                outputStream.write((parts[0]+'!'+parts[1]).toByteArray())
                                Log.d("shenyuyu",(parts[0]+'!'+parts[1]))
                            }
                            else
                            {
                                outputStream.write(('!'+parts[i]).toByteArray())
                                Log.d("shenyuyu",('!'+parts[i]))
                            }
                        }
                    }
                    else
                    {
                        outputStream.write(messageString[currentDevice].toByteArray())
                    }
                    mutexOutputing[i].unlock();
                }
            }
            else if(message=="sendShuffledMessages"){
                var messageToSend = "";
                var outputStream: OutputStream
                var randdelay = 100 +threadID%5*100+threadID%5*10+threadID%5
                if(myGroupIndex!=0)
                    outputStream = socket.outputStream
                else
                    outputStream= bluetoothSockets[pkpkindex-1]
                var k = pkpkindex-1;
                Log.d("sshuffle",pkpkid.toString()+" "+pkpkindex.toString())
                outputStream.write("shuffle".toByteArray())
                while (received[k]==0)
                {

                }
                received[k] = 0;
                var sendBuffer = "";
                for (i in 0..999) {
                    var encoded = m1[i];
                    //encoded = ECC.ElPartDec(E, B, encoded, myGroupPrivateKey?.get(myGroupID))
                    messageToSend = messageToSend + encoded.contentToString()
                    if (i == 0)
                    {
                        sendBuffer+=(("4" + pkpkid) + pkpkindex + encoded.contentToString());
                        //outputStream.write((("4" + pkpkid) + pkpkindex + encoded.contentToString()).toByteArray())
                    }
                    else if (i==999){
                        sendBuffer+=(encoded.contentToString()+"!");
                        //outputStream.write((encoded.contentToString()+"!").toByteArray())
                    }
                    else {
                        sendBuffer+=encoded.contentToString();
                        //outputStream.write((encoded.contentToString()).toByteArray())
                    }
                    if(i%1==0)
                    {
                        outputStream.write((sendBuffer).toByteArray())
                        sendBuffer = "";
                        //if(i==999)
                        while (received[k]==0)
                        {

                        }
                        received[k] = 0;
                    }


                    //outputStream.flush()
                }
                Log.d("shuffleMessage2", messageToSend)
                messageToSend = ""
                outputStream.write("shuffle".toByteArray())

                while (received[k]==0)
                {

                }
                received[k] = 0;
                sendBuffer = "";
                for (i in 0..999) {
                    var encoded =  m2[i]
                    //encoded = ECC.ElPartDec(E, B, encoded, myGroupPrivateKey?.get(myGroupID))
                    var indexSend = ""
                    if (i < 10)
                        indexSend += " "
                    indexSend += i.toString()
                    messageToSend = messageToSend + encoded.contentToString()
                    if (i == 0)
                    {
                        sendBuffer+=(("4" + pkpkid) + pkpkindex + encoded.contentToString());
                        //outputStream.write((("4" + pkpkid) + pkpkindex + encoded.contentToString()).toByteArray())
                    }
                    else if (i==999){
                        sendBuffer+=(encoded.contentToString()+"!");
                        //outputStream.write((encoded.contentToString()+"!").toByteArray())
                    }
                    else {
                        sendBuffer+=(encoded.contentToString());
                        //outputStream.write((encoded.contentToString()).toByteArray())
                    }

                    if(i%1==0)
                    {
                        outputStream.write((sendBuffer).toByteArray())
                        sendBuffer = "";
                        //if(i==999)
                        while (received[k]==0)
                        {

                        }
                        received[k] = 0;
                    }
                }
                Log.d("shuffleMessage2", messageToSend)
            }else if(message.contains("sendDecryptMessages"))
            {
                var messageToSend = "";
                var pkidtosend = message[19].toString().toInt()
                var indextosend = message[20].toString().toInt()
                val outputStream: OutputStream ;
                if(myGroupIndex==0)
                {
                    outputStream = bluetoothSockets[indextosend-1];
                }
                else
                    outputStream = socket.outputStream
                var k = indextosend-1;
                outputStream.write(("dec"+"5" + pkidtosend + indextosend).toByteArray())
                while (received[k]==0)
                {

                }
                received[k] = 0;
                var sendBuffer = "";
                for (i in 0..999) {
                    var encoded = m1[i]
                    //encoded = ECC.ElPartDec(E, B, encoded, myGroupPrivateKey?.get(myGroupID))
                    messageToSend = messageToSend + encoded.contentToString()
                    if (i == 0)
                    {
                        sendBuffer+=(("5" + pkidtosend) + indextosend + encoded.contentToString());
                        //outputStream.write((("5" + pkidtosend) + indextosend + encoded.contentToString()).toByteArray())
                    }
                    else if (i==999)
                    {
                        sendBuffer+=(encoded.contentToString()+"!");
                    }
                    else {
                        sendBuffer+=(encoded.contentToString());
                        //outputStream.write((encoded.contentToString()).toByteArray())
                    }
                    if(i%1==0)
                    {
                        outputStream.write((sendBuffer).toByteArray())
                        sendBuffer = "";
                        //if(i==999)
                        while (received[k]==0)
                        {

                        }
                        received[k] = 0;
                    }
                    //outputStream.flush()
                }
                messageToSend = ""
                //outputStream.write("!".toByteArray())
            } else if (setUpStage ==1){
                var sendString = "2"+myGroupIndex.toString();
                for(i in 0..numMember[myGroupID]-1)
                {
                    sendString+=collectedPublicKey[myGroupNum*i+myGroupIndex].toString()
                }
                if (myGroupIndex == 0) {
                    for (k in 0..connectedDeviceCnt - 1) {
                        val outputStream: OutputStream =
                            bluetoothSockets[k]
                        /*
                        while(isOutputing[k]==1)
                        {

                        }
                        isOutputing[k] = 1
                         */
                        //mutexOutputing[k].lock()
                        outputStream.write(sendString.toByteArray())
                        //mutexOutputing[k].unlock()
                        //isOutputing[k] = 0;
                    }
                } else {
                    val outputStream: OutputStream = socket.outputStream
                    //should encrypt for each user but simplified here
                    outputStream.write(sendString.toByteArray())
                }
                Log.d("BluetoothRepository", "Sent message: ${message}")
                setUpStage = 2;
            }
            else if (setUpStage ==2){
                if (myGroupIndex == 0) {
                    for (k in 0..connectedDeviceCnt - 1) {
                        val outputStream: OutputStream =
                            bluetoothSockets[k]
                        /*
                        while(isOutputing[k]==1)
                        {

                        }

                         */
                        //mutexOutputing[k].lock()
                        //isOutputing[k] = 1
                        outputStream.write(("3"+myGroupIndex.toString()).toByteArray())
                        //mutexOutputing[k].unlock()
                        //isOutputing[k] = 0;
                    }
                } else {
                    val outputStream: OutputStream = socket.outputStream
                    //should encrypt for each user but simplified here
                    outputStream.write(("3"+myGroupIndex.toString()).toByteArray())
                }
                Log.d("BluetoothRepository", "Sent message: ${message}")
                setUpStage = 4;
            }
            else if (setUpStage == 3) //generate new message
            {
                /*
                val m = ECC.randomBigInteger().mod(maxM)
                Log.d("shenyumessage",m.toString())
                Log.d("shenyupp1", m.toString());
                var encoded: Array<Point> = ECC.ElGamalEnc(E, m, B, myGroupPublicKey)
                val outputStream: OutputStream = socket.outputStream
                //encoded = ECC.ElPartDec(E, B, encoded, myGroupPrivateKey?.get(myGroupID))
                outputStream.write(("4"+encoded.contentToString()).toByteArray())
                setUpStage = 4;

                 */
            }
            else if (setUpStage == 4) //generate 100 message to shuffle for each public key
            {
                Log.d("shuffleMessage", "generate messages")
                var newmessages: ArrayList<BigInteger> = ArrayList<BigInteger>();
                for (i in 0..999) {
                    val m = ECC.randomBigInteger().mod(maxM)
                    newmessages.add(m)
                }
                for(pkid in 0..myGroupNum-1) {
                    if(pkid==myGroupIndex)
                        continue;
                    if(myGroupIndex!=0)
                        continue;
                    var messageToSend = "";
                    val outputStream: OutputStream = bluetoothSockets[pkid-1]
                    var k = pkid-1;
                    mutexOutputing[k].lock()
                    //while(isOutputing[k]==1)
                    //{

                    //}
                    //isOutputing[k] = 1
                    outputStream.write("shuffle".toByteArray())
                    while (received[k]==0)
                    {

                    }
                    received[k] = 0;
                    var sendBuffer = "";
                    for (i in 0..999) {
                        var m = newmessages[i]
                        var encoded: Array<Point> =
                            ECC.ElGamalEnc(E, m, B, myGroupPublicKey[i % myGroupNum])
                        //encoded = ECC.ElPartDec(E, B, encoded, myGroupPrivateKey?.get(myGroupID))
                        var indexSend = ""
                        if (i < 10)
                            indexSend += " "
                        indexSend += i.toString()
                        messageToSend = messageToSend + encoded.contentToString()
                        if (i==0)
                        {
                            if(pkid==myGroupIndex) {
                                sendBuffer+=("4" + pkid.toString() + (myGroupIndex + 1).mod(
                                    myGroupNum
                                ).toString() + indexSend + encoded.contentToString())
                                //outputStream.write(
                                //     ("4" + pkid.toString() + (myGroupIndex + 1).mod(
                                //        myGroupNum
                                //   ).toString() + indexSend + encoded.contentToString()).toByteArray()
                                //)
                            }
                            else {
                                sendBuffer+=("4" + pkid.toString() + (pkid).toString() + indexSend + encoded.contentToString())
                                //outputStream.write(("4" + pkid.toString() + (pkid).toString() + indexSend + encoded.contentToString()).toByteArray())
                            }
                        }
                        else if (i==999){
                            sendBuffer+=(encoded.contentToString()+"!");
                            //outputStream.write((encoded.contentToString()+"!").toByteArray())
                        }
                        else {
                            sendBuffer+=(encoded.contentToString());
                            //outputStream.write((encoded.contentToString()).toByteArray())
                        }
                        if(i%1==0)
                        {
                            outputStream.write((sendBuffer).toByteArray())
                            sendBuffer = "";
                            //if(i==999)
                            while (received[k]==0)
                            {

                            }
                            received[k] = 0;
                        }
                    }
                    sendBuffer = "";
                    messageToSend = ""
                    Log.d("shuffleMessage", messageToSend)

                    outputStream.write("shuffle".toByteArray())
                    while (received[k]==0)
                    {

                    }
                    received[k] = 0;
                    for (i in 0..999) {
                        val m = newmessages[i]
                        var encoded: Array<Point> = ECC.ElGamalInverseEnc(
                            E,
                            m,
                            B,
                            myGroupPublicKey[i % myGroupNum],
                            maxM
                        )
                        //encoded = ECC.ElPartDec(E, B, encoded, myGroupPrivateKey?.get(myGroupID))
                        var indexSend = ""
                        if (i < 10)
                            indexSend += " "
                        indexSend += i.toString()
                        messageToSend = messageToSend + encoded.contentToString()
                        if (i==0)
                        {
                            if(pkid==myGroupIndex) {
                                sendBuffer+=("4" + pkid.toString() + (myGroupIndex + 1).mod(
                                    myGroupNum
                                ).toString() + indexSend + encoded.contentToString());
                                //outputStream.write(
                                //  ("4" + pkid.toString() + (myGroupIndex + 1).mod(
                                //    myGroupNum
                                //).toString() + indexSend + encoded.contentToString()).toByteArray()
                                //)
                            }
                            else {
                                sendBuffer+=("4" + pkid.toString() + (pkid).toString() + indexSend + encoded.contentToString());
                                // outputStream.write(("4" + pkid.toString() + (pkid).toString() + indexSend + encoded.contentToString()).toByteArray())
                            }
                        }
                        else if (i==999){
                            sendBuffer+=(encoded.contentToString()+"!");
                            //outputStream.write((encoded.contentToString()+"!").toByteArray())
                        }
                        else {
                            sendBuffer+=encoded.contentToString()
                            //outputStream.write((encoded.contentToString()).toByteArray())
                        }
                        if(i%1==0)
                        {
                            outputStream.write((sendBuffer).toByteArray())
                            sendBuffer = "";
                            //if(i==999)
                            while (received[k]==0)
                            {

                            }
                            received[k] = 0;
                        }
                        //outputStream.flush()
                    }
                    /*
                    if(pkid==1)
                    {
                        for(i in 0..9) {
                            var encoded1 = messagescurrentDevice[i]
                            var encoded2 = messagescurrentDevice2[i]
                            encoded1[0] = E.sum(encoded1[0],encoded2[0])
                            encoded1[1] = E.sum(encoded1[1],encoded2[1])
                            encoded1 = ECC.ElPartDec(
                                E,
                                B,
                                encoded1,
                                myGroupPrivateKey[(i%5)*myGroupNum+4]
                            )
                            encoded1 = ECC.ElPartDec(
                                E,
                                B,
                                encoded1,
                                myGroupPrivateKey[(i%5)*myGroupNum+3]
                            )
                            encoded1 = ECC.ElPartDec(
                                E,
                                B,
                                encoded1,
                                myGroupPrivateKey[(i%5)*myGroupNum+2]
                            )
                            encoded1 = ECC.ElPartDec(
                                E,
                                B,
                                encoded1,
                                myGroupPrivateKey[(i%5)*myGroupNum+1]
                            )
                            var plain = ECC.ElGamalDec(
                                E,
                                B,
                                arrayOf(
                                    (encoded1[0]),
                                    (encoded1[1])
                                ),
                                myGroupPrivateKey[(i%5)*myGroupNum]
                            )
                            log{"test result "+" "+plain.toString()}
                        }
                    }

                     */
                    /*
                    encoded1[0] = E.sum(encoded1[0],encoded2[0])
                    encoded1[1] = E.sum(encoded1[1],encoded2[1])
                    encoded1 = ECC.ElPartDec(
                        E,
                        B,
                        encoded1,
                        myGroupPrivateKey[pkid*5+1]
                    )
                    encoded1 = ECC.ElPartDec(
                        E,
                        B,
                        encoded1,
                        myGroupPrivateKey[pkid*5+2]
                    )
                    encoded1 = ECC.ElPartDec(
                        E,
                        B,
                        encoded1,
                        myGroupPrivateKey[pkid*5+3]
                    )
                    encoded1 = ECC.ElPartDec(
                        E,
                        B,
                        encoded1,
                        myGroupPrivateKey[pkid*5+4]
                    )
                    var plain = ECC.ElGamalDec(
                        E,
                        B,
                        arrayOf(
                            (encoded1[0]),
                            (encoded1[1])
                        ),
                        myGroupPrivateKey[pkid*5]
                    )
                    log{"test result "+" "+plain.toString()}

                     */
                    Log.d("shuffleMessage", messageToSend)

                    //isOutputing[k] = 0;
                    mutexOutputing[k].unlock()
                    //break;
                }
                setUpStage = 5
            }
            else if (setUpStage == 5) //send 100 messages to decrypt
            {
                /*
                var messageToSend = "";
                val outputStream: OutputStream = socket.outputStream
                for (i in 0..99) {
                    val m = ECC.randomBigInteger().mod(maxM)
                    var encoded: Array<Point> = ECC.ElGamalEnc(E, m, B, myGroupPublicKey)
                    //encoded = ECC.ElPartDec(E, B, encoded, myGroupPrivateKey?.get(myGroupID))
                    var indexSend = ""
                    if(i<10)
                        indexSend+=" "
                    indexSend+=i.toString()
                    messageToSend = messageToSend +encoded.contentToString()
                    if(i==0)
                        outputStream.write(("5" + "0"+myGroupIndex.toString()+indexSend+encoded.contentToString()).toByteArray())
                    else
                        outputStream.write((encoded.contentToString()).toByteArray())
                    //outputStream.flush()
                }
                outputStream.write("!".toByteArray())
                Log.d("shuffleMessage",messageToSend)
                setUpStage = 5

                 */
            }
            else if (setUpStage == 6) //re-encrypt message
            {

            }
            else
            {
                val outputStream: OutputStream = socket.outputStream
                outputStream.write(("9"+message).toByteArray())
                Log.d("BluetoothRepository", "Sent message: ${message}")
            }
            if(message=="sendShuffledMessages"||message.contains("sendDecryptMessages"))
            //isOutputing[max(0,pkpkindex-1)] = 0;
                mutexOutputing[max(0,pkpkindex-1)].unlock()
        }
    }


    fun startListener() {
        val job = fileReceiverJob
        if (job != null && job.isActive) {
            return
        }
        fileReceiverJob = viewModelScope.launch(context = Dispatchers.IO) {
            _fileTransferViewState.emit(value = FileTransferViewState.Idle)
            var serverSocket: ServerSocket? = null
            var clientInputStream: InputStream? = null
            var objectInputStream: ObjectInputStream? = null
            var fileOutputStream: FileOutputStream? = null
            try {
                //_fileTransferViewState.emit(value = FileTransferViewState.Connecting)
                log {
                    "开启 Socket"
                }
                serverSocket = ServerSocket()
                serverSocket.bind(InetSocketAddress(port++))
                serverSocket.reuseAddress = true
                serverSocket.soTimeout = 1500000
                log {
                    "socket accept，十五秒内如果未成功则断开链接"
                }
                val client = serverSocket.accept()
                Log.d("shenshen","hanle port "+port.toString())
                var clientOut = client.getOutputStream()
                clientOut.write("1".toByteArray())
                if(bluetoothSockets.size<10)
                {
                    for(i in 0..10)
                        bluetoothSockets.add(clientOut)
                    socketCnt++
                }
                else
                    bluetoothSockets[socketCnt++] = clientOut;
                log{"socketCnt: "+socketCnt}
                var currentDevice = socketCnt-1;
                //clientOut.close()
                Log.d("shenshen","accept "+client.localAddress)
                //_fileTransferViewState.emit(value = FileTransferViewState.Receiving)
                clientInputStream = client.getInputStream()
                //objectInputStream = ObjectInputStream(clientInputStream)
                //val fileTransfer = objectInputStream.readObject() as FileTransfer
                //val file = File(getCacheDir(context = getApplication()), fileTransfer.fileName)
                log {
                    buildString {
                        append("连接成功，待接收的文件: ")
                        append("\n")
                        append("文件将保存到: ")
                        append("\n")
                        append("开始传输文件")
                    }
                }
                val buffer = ByteArray(1024 * 1024)
                while (true) {
                    //if(!(locked[currentDevice] == 1))
                    {
                        // mutexReceiving.lock()
                        //mutexReceiving.unlock()
                    }
                    val length = clientInputStream.read(buffer)
                    val bytes = length
                    if (bytes > 0) {
                        var incomingMessage = String(buffer, 0, bytes).trim()
                        //log{incomingMessage}
                        //continue;
                        if(incomingMessage[0]=='?'&&incomingMessage[incomingMessage.length-1]=='?')
                            continue;
                        //("incoming",incomingMessage)
                        //log(incomingMessage)
                        if(incomingMessage.contains("received"))
                        {
                            received[currentDevice] = 1;
                            while(incomingMessage.contains("received"))
                            {
                                for(i in 0..incomingMessage.length)
                                {
                                    if(incomingMessage[i]=='r'&&incomingMessage[i+1]=='e')
                                    {
                                        incomingMessage = incomingMessage.substring(0,i)+incomingMessage.substring(i+8,incomingMessage.length)
                                        break;
                                    }
                                }
                            }
                        }
                        if (incomingMessage.isNotBlank()) {
                            if (incomingMessage[0]=='1'||current_stage[currentDevice]==1) {
                                var finished = 0;
                                if(initialized2==0)
                                {
                                    if (collectedShares.size < 100) {
                                        for (i in 0..99) {
                                            myGroupPrivateKey.add(BigInteger((i).toString()))
                                            groupPrivateKey.add(BigInteger((i).toString()))
                                            myGroupPublicKey.add(Point(BigInteger("0"), BigInteger("0"), 0))
                                            collectedShares.add(arrayOf(BigInteger((i + 1).toString())))
                                        }
                                    }
                                }
                                if(current_stage[currentDevice]==-1)
                                {
                                    messageString[currentDevice] = "";
                                    current_stage[currentDevice] = 1;
                                    messageString[currentDevice] +=incomingMessage
                                }
                                else if(current_stage[currentDevice]==1)
                                {
                                    messageString[currentDevice] +=incomingMessage
                                }
                                if(incomingMessage.contains("?", ignoreCase = true))
                                {
                                    finished = 1;
                                    messageString[currentDevice] = messageString[currentDevice].substring(0,messageString[currentDevice].length-1)
                                    current_stage[currentDevice] = -1
                                }
                                if(finished==1) {
                                    var parts = messageString[currentDevice].split('!')
                                    for (i in 0..parts.size-1)
                                    {
                                        Log.d("BluetoothRepository",parts[i])
                                    }
                                    var memberIndex = messageString[currentDevice][1].toString().toInt();
                                    for (i in 0..myGroupNum - 1) {
                                        Log.d("1plainmessage ", i.toString())
                                        var incomingArray =
                                            stringToBigIntegerArray(parts[i + 1])
                                        var arrayIndex = i;
                                        collectedShares.set(
                                            myGroupNum * arrayIndex + memberIndex,
                                            incomingArray
                                        )
                                        Log.d(
                                            "BluetoothRepository",
                                            "Received message:" + collectedShares[arrayIndex].contentToString()
                                        )
                                        //log{collectedShares[myGroupNum*arrayIndex+memberIndex].contentToString()}
                                    }
                                    //myGroupNum = max(myGroupNum,arrayIndex+1)
                                    //log(collectedShares[myGroupNum*arrayIndex+memberIndex].contentToString())
                                    if (myGroupIndex == 0) {
                                        messageString[currentDevice] = messageString[currentDevice] +"?"
                                        previousSender = memberIndex - 1;
                                        tempDeviceID = currentDevice
                                        sendMessage("sendtoall",ArrayList<Array<Point>>(),ArrayList<Array<Point>>(),0,0, Random.nextInt(0, 99999999))
                                    } else {
                                        if (initialized2 == 0) {
                                            //sendMessage("init")
                                        }
                                    }
                                }
                            }
                            else if(incomingMessage[0]=='2'&&current_stage[currentDevice]==-1)
                            {
                                messageString[currentDevice] = incomingMessage
                                var receivedIndex = incomingMessage[1].toString().toInt()
                                log{ receivedIndex.toString() }
                                incomingMessage = incomingMessage.substring(2,incomingMessage.length)
                                var parts = incomingMessage.split(',','=')
                                for(i in 0..myGroupNum-1) {
                                    var receivedPublicKey =
                                        Point(BigInteger(parts[5*i+1]), BigInteger(parts[5*i+3]), 0)
                                    collectedPublicKey.set(
                                        i * myGroupNum + receivedIndex,
                                        receivedPublicKey
                                    )
                                }
                                if(myGroupIndex==0)
                                {
                                    previousSender = receivedIndex-1;
                                    tempDeviceID = currentDevice
                                    sendMessage("sendtoall",ArrayList<Array<Point>>(),ArrayList<Array<Point>>(),0,0, Random.nextInt(0, 99999999))
                                }

                            }
                            else if(incomingMessage[0]=='3'&&current_stage[currentDevice]==-1)
                            {
                                Log.d("shenshen3",myGroupIndex.toString()+" "+myGroupNum.toString()+" "+collectedPublicKey.size)
                                for (i in 0..myGroupNum-1)
                                {
                                    //Log.d("shenshen3",i.toString())
                                    myGroupPublicKey[i] = E.sum(collectedPublicKey?.get(i*myGroupNum+0),collectedPublicKey?.get(i*myGroupNum+1))
                                    //log("groupKey: "+myGroupPublicKey.toString())
                                    var keySize = myGroupNum
                                    for (j in 2..keySize-1)
                                    {
                                        myGroupPublicKey[i] = E.sum(myGroupPublicKey[i],collectedPublicKey.get(i*myGroupNum+j))
                                    }
                                    log{"groupKey: "+myGroupPublicKey[i].toString()}
                                    //log{"groupKey: "+collectedShares[i].contentToString()}
                                }

                                for(k in 0..4)
                                {
                                    for(i in 0..myGroupNum-1)
                                    {
                                        var tempShre =  collectedShares[0+i*myGroupNum][k]+collectedShares[1+i*myGroupNum][k]
                                        for(j in 2..myGroupNum-1)
                                        {
                                            tempShre+=collectedShares[j+i*myGroupNum][k]
                                        }
                                        tempShre = tempShre.mod(prime)
                                        //need change
                                        groupPrivateKey[i*myGroupNum+k] = ECC.getPartpri(SecretShare(k,tempShre), prime,k,5);
                                        myGroupPrivateKey[i*myGroupNum+k] = groupPrivateKey[i*myGroupNum+k]
                                        log{"groupPrivateKey "+i+" "+k+" "+ myGroupPrivateKey[i*myGroupNum+k]}
                                        //log{"received shares " +k +" " +i+" "+collectedShares[myGroupNum * i + k].contentToString()}
                                        //log{"mygroupprivatekey "+i+" "+groupPrivateKey[i].toString()}
                                        //log{"private key "+i+" "+k+" "+myGroupPrivateKey[i].toString()}
                                    }
                                }
                                var m = ECC.randomBigInteger().mod(maxM)
                                var encoded1 =
                                    ECC.ElGamalEnc(E, m, B, myGroupPublicKey[1])
                                var encoded2  =
                                    ECC.ElGamalInverseEnc(E, m, B, myGroupPublicKey[1],maxM)
                            }
                            //else if((incomingMessage[0]=='4'&&current_stage[currentDevice]==-1)||(incomingMessage.contains("?4", ignoreCase = true)&&current_stage[currentDevice]==-1))
                            //else if((incomingMessage[0]=='4'&&current_stage[currentDevice]==-1))
                            else if((incomingMessage.contains("shuffle"))&&(current_stage[currentDevice]==-1||current_stage[currentDevice]==4))
                            {
                                receivedRoundResult[currentDevice] = 1;
                                //if(current_stage[currentDevice]==-1&&roundCnt[currentDevice]==0)
                                {
                                }
                                if(roundCnt[currentDevice]==0)
                                {
                                    //mutexReceiving.lock()
                                    //locked[currentDevice] = 1;
                                    messageString[currentDevice] = "";
                                    messageString2[currentDevice] = "";
                                }
                                /*
                                if(incomingMessage.length>7)
                                {
                                    if(roundCnt[currentDevice]==0)
                                        messageString[currentDevice]+=incomingMessage.substring(7,incomingMessage.length)
                                    else
                                        messageString2[currentDevice]+=incomingMessage.substring(7,incomingMessage.length)
                                }

                                 */
                                current_stage[currentDevice] = 4;
                                /*
                                if(incomingMessage.contains("?4", ignoreCase = true))
                                {
                                    for (i in 0..incomingMessage.length-1)
                                    {
                                        if(incomingMessage[i]=='?'&&incomingMessage[i+1]=='4'){
                                            incomingMessage = incomingMessage.substring(i+1,incomingMessage.length)
                                            break;
                                        }
                                    }
                                }
                                 */
                                Log.d("received plaintext"+currentDevice+roundCnt[currentDevice],incomingMessage)
                                if(roundCnt[currentDevice]==0) {
                                    bluetoothSockets[currentDevice].write("received".toByteArray())
                                }
                                else
                                    bluetoothSockets[currentDevice].write("received".toByteArray())


                                //bluetoothSockets[currentDevice].write("received".toByteArray())
                            }
                            else if(current_stage[currentDevice]==4)
                            {
                                //Log.d("ssshenyu",incomingMessage)
                                if(roundCnt[currentDevice]==0)
                                    messageString[currentDevice] +=incomingMessage
                                else
                                    messageString2[currentDevice]+=incomingMessage
                                if(incomingMessage.contains("!", ignoreCase = true)) {
                                    current_stage[currentDevice] = -1
                                }
                                bluetoothSockets[currentDevice].write("received".toByteArray())
                                /*
                                if(incomingMessage.contains("?4", ignoreCase = true))
                                {
                                    for (i in 0..incomingMessage.length-1)
                                    {
                                        if(incomingMessage[i]=='?'&&incomingMessage[i+1]=='4'){
                                            var tempIncoming = incomingMessage.substring(i+1,incomingMessage.length)
                                            Log.d("plainmessage received plaintext2",tempIncoming)
                                            messageString2[currentDevice]+=tempIncoming
                                            current_stage[currentDevice] = 4;
                                            if(tempIncoming.contains("!", ignoreCase = true))
                                            {
                                                roundCnt[currentDevice] = 1-roundCnt[currentDevice]
                                                current_stage[currentDevice] = -1
                                            }
                                            break;
                                        }
                                    }
                                }

                                 */
                                //log("11111"+messageString)o
                                //log("22222"+messageString2[currentDevice])
                                if(incomingMessage.contains("!", ignoreCase = true))
                                {
                                    //bluetoothSockets[currentDevice].write("received".toByteArray())
                                    receivedRoundResult[currentDevice] = 0;
                                    //Log.d("plainmessage "+currentDevice+" "+roundCnt[currentDevice]+" :",messageString[currentDevice])
                                    //Log.d("plainmessage2 "+currentDevice+" "+roundCnt[currentDevice]+" :",messageString2[currentDevice])
                                    //log{messageString}
                                    //log{messageString2[currentDevice]}
                                    //log(""+messageString)
                                    if(roundCnt[currentDevice]==1)
                                    {
                                        //locked[currentDevice] = 0;
                                        //mutexReceiving.unlock()
                                        var parts = messageString[currentDevice].split(',','=')
                                        var parts2 = messageString2[currentDevice].split(',','=')
                                        var messagescurrentDevice = ArrayList<Array<Point>>();
                                        var messages2currentDevice  = ArrayList<Array<Point>>();
                                        var pkid = messageString2[currentDevice][1].toString().toInt()
                                        var currentIndex = (messageString2[currentDevice][2].toString().toInt())
                                        Log.d("shenshen","pkid "+pkid+" index "+currentIndex+" my index "+myGroupIndex)
                                        log{"pkid "+pkid+" index "+currentIndex+" my index "+myGroupIndex}
                                        //log(messageString)
                                        if(true) {
                                            log{myGroupID.toString()+" shuffle messages "+pkid.toString()}
                                            for (i in 0..999) {
                                                //Log.d("shensheni"+i,parts[1 + 11 * i]+" "+i+" "+parts[3 + 11 * i])
                                                //Log.d("shensheni"+i,parts[7 + 11 * i]+"  "+i+" "+parts[9 + 11 * i])
                                                //Log.d("shensheni"+i,parts2[1 + 11 * i]+" "+i+" "+parts2[3 + 11 * i])
                                                //Log.d("shensheni"+i,parts2[7 + 11 * i]+"  "+i+" "+parts2[9 + 11 * i])
                                                var receivedCipher1 = Point(
                                                    BigInteger(parts[1 + 11 * i]),
                                                    BigInteger(parts[3 + 11 * i]),
                                                    0
                                                )
                                                var receivedCipher2 = Point(
                                                    BigInteger(parts[7 + 11 * i]),
                                                    BigInteger(parts[9 + 11 * i]),
                                                    0
                                                )
                                                var receivedCipher3 = Point(
                                                    BigInteger(parts2[1 + 11 * i]),
                                                    BigInteger(parts2[3 + 11 * i]),
                                                    0
                                                )
                                                var receivedCipher4 = Point(
                                                    BigInteger(parts2[7 + 11 * i]),
                                                    BigInteger(parts2[9 + 11 * i]),
                                                    0
                                                )
                                                /*
                                                var pl1 = ECC.ElGamalDec(
                                                    E,
                                                    B,
                                                    arrayOf(
                                                        E.sum(receivedCipher1, receivedCipher3),
                                                        E.sum(receivedCipher2, receivedCipher4)
                                                    ),
                                                    testPrivateKey
                                                )*/
                                                //var pl2 = ECC.ElGamalDec(E,B, arrayOf(receivedCipher3,receivedCipher4),testPrivateKey)
                                                //E.mul(receivedCipher1,receivedCipher3)
                                                //log(pl1.multiply(pl2).mod(prime).toString())
                                                messagescurrentDevice.add(
                                                    arrayOf(
                                                        receivedCipher1,
                                                        receivedCipher2
                                                    )
                                                )
                                                messages2currentDevice.add(
                                                    arrayOf(
                                                        receivedCipher3,
                                                        receivedCipher4
                                                    )
                                                )
                                            }
                                            //log(messages[0].contentToString())
                                            messageString[currentDevice] = ""
                                            messageString2[currentDevice] = ""
                                            var pkidtosend = pkid;
                                            var indextosend = currentIndex
                                            if(currentIndex==myGroupIndex) {

                                                messagescurrentDevice  = MultithreadElGamalShuffle(
                                                    E,
                                                    B,
                                                    messagescurrentDevice ,
                                                    myGroupPublicKey[pkid]
                                                )
                                                messages2currentDevice  = MultithreadElGamalShuffle(
                                                    E,
                                                    B,
                                                    messages2currentDevice ,
                                                    myGroupPublicKey[pkid]
                                                )


                                                indextosend = (currentIndex+1)%myGroupNum;
                                                if((currentIndex+1)%myGroupNum==pkid)
                                                {
                                                    Log.d("shenshen",pkid.toString()+" shuffle successed")
                                                    log{pkid.toString()+" shuffle successed"}
                                                    //send message to decrypt
                                                    for(i in 0..999) {
                                                        messagescurrentDevice[i][0] = E.sum(messagescurrentDevice[i][0], messages2currentDevice[i][0])
                                                        messagescurrentDevice[i][1] = E.sum(messagescurrentDevice[i][1], messages2currentDevice[i][1])
                                                    }

                                                    if(pkid==1)
                                                    {
                                                        for(i in 0..10) {
                                                            var encoded1 = messagescurrentDevice[i]
                                                            encoded1 = ECC.ElPartDec(
                                                                E,
                                                                B,
                                                                encoded1,
                                                                myGroupPrivateKey[(i%5)*myGroupNum+4]
                                                            )
                                                            encoded1 = ECC.ElPartDec(
                                                                E,
                                                                B,
                                                                encoded1,
                                                                myGroupPrivateKey[(i%5)*myGroupNum+3]
                                                            )
                                                            encoded1 = ECC.ElPartDec(
                                                                E,
                                                                B,
                                                                encoded1,
                                                                myGroupPrivateKey[(i%5)*myGroupNum+2]
                                                            )
                                                            encoded1 = ECC.ElPartDec(
                                                                E,
                                                                B,
                                                                encoded1,
                                                                myGroupPrivateKey[(i%5)*myGroupNum+1]
                                                            )
                                                            var plain = ECC.ElGamalDec(
                                                                E,
                                                                B,
                                                                arrayOf(
                                                                    (encoded1[0]),
                                                                    (encoded1[1])
                                                                ),
                                                                myGroupPrivateKey[(i%5)*myGroupNum]
                                                            )
                                                            log{"test result "+" "+plain.toString()}
                                                            log { "received " + i + " " + messagescurrentDevice[i].contentToString() }
                                                        }
                                                    }


                                                    //finished shuffle ask every party to decrypt
                                                    indextosend = pkidtosend
                                                    viewModelScope.launch(context = Dispatchers.IO) {
                                                        sendMessage("sendDecryptMessages"+pkid+pkid,  messagescurrentDevice, messages2currentDevice,pkidtosend,pkidtosend, Random.nextInt(0, 99999999))
                                                    }
                                                }
                                                else
                                                {
                                                    //log{pkid.toString()+" shuffle send to all"}
                                                    viewModelScope.launch(context = Dispatchers.IO) {
                                                        sendMessage("sendShuffledMessages",messagescurrentDevice, messages2currentDevice,pkidtosend,indextosend, Random.nextInt(0, 99999999))
                                                    }
                                                }
                                            }
                                            else if(myGroupIndex==0)
                                            {
                                                viewModelScope.launch(context = Dispatchers.IO) {
                                                    sendMessage("sendShuffledMessages",messagescurrentDevice, messages2currentDevice,pkidtosend,indextosend, Random.nextInt(0, 99999999))
                                                }
                                            }
                                        }
                                    }
                                    roundCnt[currentDevice] = 1-roundCnt[currentDevice];
                                }
                            }
                            else if((incomingMessage.contains("dec"))&&(current_stage[currentDevice]==-1))
                            {
                                messageString[currentDevice] = ""
                                current_stage[currentDevice] = 5;
                                for(i in 0..incomingMessage.length)
                                {
                                    if(incomingMessage[i]=='d'&&incomingMessage[i+1]=='e'&&incomingMessage[i+2]=='c')
                                    {
                                        messageString[currentDevice]+=incomingMessage.substring(i+3,incomingMessage.length)
                                        break;
                                    }
                                }
                                //mutexReceiving.lock()
                                //locked[currentDevice] = 1;
                                bluetoothSockets[currentDevice].write("received".toByteArray())
                                Log.d("received plaintext",incomingMessage)
                            }
                            else if(current_stage[currentDevice]==5)
                            {
                                messageString[currentDevice] +=incomingMessage
                                bluetoothSockets[currentDevice].write("received".toByteArray())
                                if(incomingMessage.contains("!", ignoreCase = true))
                                {
                                    //locked[currentDevice] = 0;
                                    //mutexReceiving.unlock()
                                    //bluetoothSockets[currentDevice].write("received".toByteArray())
                                    //Log.d("plainmessage "+"",messageString[currentDevice])
                                    current_stage[currentDevice] = -1
                                    var parts = messageString[currentDevice].split(',','=')
                                    var messagescurrentDevice  = ArrayList<Array<Point>>();
                                    var pkid = messageString[currentDevice][1].toString().toInt()
                                    var currentIndex = (messageString[currentDevice][2].toString().toInt())
                                    Log.d("shenshen","pkid "+pkid+" index "+currentIndex+" my index "+myGroupIndex)
                                    log{"pkiddd "+pkid+" index "+currentIndex+" my index "+myGroupIndex}
                                    if(currentIndex==myGroupIndex) {
                                        log{myGroupID.toString()+" decrypt messages "+pkid.toString()}
                                        /*
                                        val value = viewModelScope.async { // creates worker thread
                                            for (i in 0..999)
                                            viewModelScope.launch {
                                                var receivedCipher1 = Point(
                                                    BigInteger(parts[1 + 11 * i]),
                                                    BigInteger(parts[3 + 11 * i]),
                                                    0
                                                )
                                                var receivedCipher2 = Point(
                                                    BigInteger(parts[7 + 11 * i]),
                                                    BigInteger(parts[9 + 11 * i]),
                                                    0
                                                )
                                                //Log.d("shenshen","end1"+pkid)
                                                //Log.d("shenshen","end2 "+myGroupPrivateKey[pkid].toString())
                                                //Log.d("shenshen","end3")
                                                //var pl2 = ECC.ElGamalDec(E,B, arrayOf(receivedCipher3,receivedCipher4),testPrivateKey)
                                                //E.mul(receivedCipher1,receivedCipher3)
                                                //log(pl1.multiply(pl2).mod(prime).toString())
                                                if((currentIndex+1)%myGroupNum==pkid)
                                                {
                                                    Log.d("shenshen",pkid.toString()+" var "+myGroupPrivateKey[pkid]+" "+pkid)
                                                    Log.d("shenshen",arrayOf(
                                                        (receivedCipher1),
                                                        (receivedCipher2)
                                                    ).contentToString())
                                                    var plain = ECC.ElGamalDec(
                                                        E,
                                                        B,
                                                        arrayOf(
                                                            (receivedCipher1),
                                                            (receivedCipher2)
                                                        ),
                                                        myGroupPrivateKey[pkid]
                                                    )
                                                    Log.d("shenshen",pkid.toString()+" result "+i+" "+plain.toString())
                                                    log{pkid.toString()+" result "+i+" "+plain.toString()}
                                                    //send message to decrypt
                                                }
                                                else
                                                {
                                                    var pl1 = ECC.ElPartDec(
                                                        E,
                                                        B,
                                                        arrayOf(
                                                            (receivedCipher1),
                                                            (receivedCipher2)
                                                        ),
                                                        myGroupPrivateKey[pkid]
                                                    )
                                                    messagescurrentDevice.add(pl1)
                                                }
                                            }
                                        }
                                        value.await()

                                         */
                                        val value = viewModelScope.async {
                                            for (i in 0..999) {
                                                viewModelScope.launch {
                                                    //Log.d("shenshen",parts[1 + 11 * i]+" "+i+" "+parts[3 + 11 * i])
                                                    //Log.d("shenshen2",parts[7 + 11 * i]+"  "+i+" "+parts[9 + 11 * i])
                                                    var receivedCipher1 = Point(
                                                        BigInteger(parts[1 + 11 * i]),
                                                        BigInteger(parts[3 + 11 * i]),
                                                        0
                                                    )
                                                    var receivedCipher2 = Point(
                                                        BigInteger(parts[7 + 11 * i]),
                                                        BigInteger(parts[9 + 11 * i]),
                                                        0
                                                    )
                                                    //Log.d("shenshen","end1"+pkid)
                                                    //Log.d("shenshen","end2 "+myGroupPrivateKey[pkid].toString())
                                                    //Log.d("shenshen","end3")
                                                    //var pl2 = ECC.ElGamalDec(E,B, arrayOf(receivedCipher3,receivedCipher4),testPrivateKey)
                                                    //E.mul(receivedCipher1,receivedCipher3)
                                                    //log(pl1.multiply(pl2).mod(prime).toString())
                                                    if ((currentIndex + 1) % myGroupNum == pkid) {
                                                        //Log.d("shenshen",pkid.toString()+" var "+myGroupPrivateKey[pkid]+" "+pkid)
                                                        var plain = ECC.ElGamalDec(
                                                            E,
                                                            B,
                                                            arrayOf(
                                                                (receivedCipher1),
                                                                (receivedCipher2)
                                                            ),
                                                            myGroupPrivateKey[(i % 5) * myGroupNum + myGroupIndex]
                                                        )
                                                        //Log.d("shenshen",pkid.toString()+" result "+i+" "+plain.toString())
                                                        log { pkid.toString() + " result " + i + " " + plain.toString() }
                                                        //send message to decrypt
                                                    } else {
                                                        var pl1 = ECC.ElPartDec(
                                                            E,
                                                            B,
                                                            arrayOf(
                                                                (receivedCipher1),
                                                                (receivedCipher2)
                                                            ),
                                                            myGroupPrivateKey[(i % 5) * myGroupNum + myGroupIndex]
                                                        )
                                                        messagescurrentDevice.add(pl1)
                                                    }
                                                }
                                            }
                                        }
                                        value.await()


                                        var pkidtosend = pkid;
                                        var indextosend = (currentIndex+1)%myGroupNum;
                                        if((currentIndex+1)%myGroupNum==pkid)
                                        {
                                            //Log.d("shenshen",pkid.toString()+" decrypt successed")
                                            log{pkid.toString()+" decrypt successed"}
                                            //send message to decrypt
                                            //sendMessage("sendDecryptMessages")
                                        }
                                        else
                                        {
                                            sendMessage("sendDecryptMessages"+pkid+indextosend,messagescurrentDevice,ArrayList<Array<Point>>(),pkidtosend,indextosend, Random.nextInt(0, 99999999))
                                        }
                                    }
                                    else if(myGroupIndex==0)
                                    {
                                        for (i in 0..999) {
                                            var receivedCipher1 = Point(
                                                BigInteger(parts[1 + 11 * i]),
                                                BigInteger(parts[3 + 11 * i]),
                                                0
                                            )
                                            var receivedCipher2 = Point(
                                                BigInteger(parts[7 + 11 * i]),
                                                BigInteger(parts[9 + 11 * i]),
                                                0
                                            )
                                            messages[currentDevice].add(arrayOf(
                                                (receivedCipher1),
                                                (receivedCipher2)
                                            ))
                                        }
                                        var pkidtosend = pkid;
                                        var indextosend = (currentIndex);
                                        sendMessage("sendDecryptMessages"+pkid+currentIndex,messages[currentDevice],ArrayList<Array<Point>>(),pkidtosend,indextosend, Random.nextInt(0, 99999999))
                                    }
                                }
                            }
                            else if(incomingMessage[0]=='6'&&current_stage[currentDevice]==-1)
                            {
                                incomingMessage = incomingMessage.substring(1,incomingMessage.length)
                                log{"error content"}
                            }
                            else if(incomingMessage[0]=='7'&&current_stage[currentDevice]==-1)
                            {
                                incomingMessage = incomingMessage.substring(1,incomingMessage.length)
                                log{"error content"}
                            }
                            else if(incomingMessage[0]=='9'&&current_stage[currentDevice]==-1)
                            {
                                incomingMessage = incomingMessage.substring(1,incomingMessage.length)
                                log{"error content"}
                            }
                        }

                    }
                }
                //_fileTransferViewState.emit(value = FileTransferViewState.Success(file = file))
                log {
                    "文件接收成功"
                }
            } catch (throwable: Throwable) {
                Log.d("shenshen",throwable.message.toString())
                log {
                    "抛出异常: " + throwable.message
                }
                _fileTransferViewState.emit(value = FileTransferViewState.Failed(throwable = throwable))
            } finally {
                //serverSocket?.close()
                //clientInputStream?.close()
                //objectInputStream?.close()
                //fileOutputStream?.close()
            }
        }
    }
    fun stringToBigIntegerArray(input: String): Array<BigInteger> {
        var temp = input.substring(1,input.length-1)
        // Split the string by a delimiter (e.g., space or comma) and convert to BigInteger
        return temp.split(",")  // Change the delimiter as needed (e.g., "," or " ")
            .map { BigInteger(it.trim()) }  // Convert each part to BigInteger
            .toTypedArray()  // Convert the list to an array
    }
    private fun getCacheDir(context: Context): File {
        val cacheDir = File(context.cacheDir, "FileTransfer")
        cacheDir.mkdirs()
        return cacheDir
    }

    private suspend fun log(log: () -> Any) {
        _log.emit(value = log().toString())
    }


}