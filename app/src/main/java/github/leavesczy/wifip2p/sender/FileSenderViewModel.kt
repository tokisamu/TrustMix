package github.leavesczy.wifip2p.sender

import android.app.Application
import android.bluetooth.BluetoothDevice
import android.content.Context
import android.net.Uri
import android.util.Log
import androidx.core.net.toFile
import androidx.documentfile.provider.DocumentFile
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import github.leavesczy.wifip2p.ECC
import github.leavesczy.wifip2p.ElGamel
import github.leavesczy.wifip2p.FinitePrimeField
import github.leavesczy.wifip2p.Point
import github.leavesczy.wifip2p.PrimeCurve
import github.leavesczy.wifip2p.SecretShare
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
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.ObjectOutputStream
import java.io.OutputStream
import java.math.BigInteger
import java.net.InetSocketAddress
import java.net.Socket
import java.security.SecureRandom
import java.util.Calendar
import java.util.Date
import java.util.UUID
import kotlin.random.Random

/**
 * @Author: CZY
 * @Date: 2022/9/26 10:38
 * @Desc:
 */
class FileSenderViewModel(context: Application) : AndroidViewModel(context) {

    private val _fileTransferViewState = MutableSharedFlow<FileTransferViewState>()

    val fileTransferViewState: SharedFlow<FileTransferViewState>
        get() = _fileTransferViewState

    private val _log = MutableSharedFlow<String>()
    private var socket: Socket = Socket();
    private var port = 1995
    private var oldport = 1994;
    private var maxIndex = 0;
    private var isSending  = 0;
    private var mutexSending = Mutex()
    private var mutexReceiving = Mutex()
    private var bluetoothSockets: ArrayList<Socket> = ArrayList<Socket>()
    var current_stage = -1;
    var locked = 0;
    var messageString = "";
    var messageString2 = "";
    private var connectedDeviceCnt = 0;
    private var received = 0;
    private var previousSender = 0;
    private var isConnected = false
    private var groupPrivateKey: ArrayList<BigInteger>  = ArrayList<BigInteger>()
    private var myShares: ArrayList<Array<SecretShare>> = ArrayList<Array<SecretShare>>()
    private var mySecret: ArrayList<BigInteger> = ArrayList<BigInteger>()
    private var myGroupPublicKey: ArrayList<Point> =  ArrayList<Point>()
    private var collectedPublicKey: ArrayList<Point> = ArrayList<Point>()
    private var collectedShares: ArrayList<Array<BigInteger>> = ArrayList<Array<BigInteger>>()
    private var setUpStage = 0;
    private var myGroupNum = 1;
    private var roundCnt = 0;
    private var numMember = arrayOf(1, 1, 1, 1, 1)
    private var groupOrder = arrayOf(0, 1, 2, 3, 4,5,6,7,8,9,10)
    private var storedDevices: ArrayList<BluetoothDevice>? = null
    private var myGroupID = 1
    private var parentDevice: BluetoothDevice? = null
    private var myGroupNumMember = 1;
    private var myGroupIndex = 1;
    private var myGroupPrivateKey: ArrayList<BigInteger>  = ArrayList<BigInteger>()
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
    private var initialized = true;
    val log: SharedFlow<String>
        get() = _log
    private var initialized2 = 0;
    //need change
    private var socketCnt = 5;
    private var fileSenderJob: Job? = null
    fun sendMessage(message: String, m1: ArrayList<Array<Point>>, m2: ArrayList<Array<Point>>, pkpkid: Int, pkpkindex: Int, threadID: Int)  {
        viewModelScope.launch(context = Dispatchers.IO) {
            mutexSending.lock();
            var current = Date().time
            /*
            while(isSending!=threadID+1)
            {
                while(isSending!=0)
                {
                    while(Date().time-current<250)
                    {

                    }
                    current = Date().time
                }
                isSending = threadID+1;
            }
            while(isSending!=threadID+1)
            {
                while(isSending!=0)
                {
                }
                isSending = threadID+1;
            }
            while(isSending!=threadID+1)
            {
                while(isSending!=0)
                {
                }
                isSending = threadID+1;
            }
            while(isSending!=threadID+1)
            {
                while(isSending!=0)
                {
                }
                isSending = threadID+1;
            }
            while(isSending!=threadID+1)
            {
                while(isSending!=0)
                {
                }
                isSending = threadID+1;
            }
            while(isSending!=threadID+1)
            {
                while(isSending!=0)
                {
                }
                isSending = threadID+1;
            }
             */
            if (initialized2 == 0) {
                //need change
                connectedDeviceCnt = socketCnt;
                numMember[myGroupID] = socketCnt;
                myGroupNum = socketCnt;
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
                        collectedShares.add(arrayOf(BigInteger((i + 1).toString())))
                        myGroupPublicKey.add(Point(BigInteger("0"),BigInteger("0"),0))
                        myGroupPrivateKey.add(BigInteger((i).toString()))
                        groupPrivateKey.add(BigInteger((i).toString()))
                    }
                }
                var stringToSend = "1"
                stringToSend += BigInteger(myGroupIndex.toString())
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
                    log{"generated shares "+ i+" "+myGroupIndex+" "+sendToArray.contentToString()}
                    stringToSend += sendToArray.contentToString();
                    setUpStage = 1;
                    if(i==numMember[myGroupID]-1)
                        stringToSend+="?"
                    if (myGroupIndex == 0) {
                    } else {
                        val outputStream: OutputStream = socket.outputStream
                        //should encrypt for each user but simplified here
                        outputStream.write(stringToSend.toByteArray())
                    }
                }
            }else if (message == "sendtoall") {
                for (i in 0..connectedDeviceCnt - 1) {
                    if (i == previousSender)
                        continue;
                    val outputStream: OutputStream = bluetoothSockets[i].outputStream
                    outputStream.write(messageString.toByteArray())
                }
            } else if (message == "sendShuffledMessages") {
                var messageToSend = "";
                var outputStream: OutputStream

                if (myGroupIndex != 0)
                    outputStream = socket.outputStream
                else
                    outputStream = bluetoothSockets[pkpkindex - 1].outputStream
                outputStream.write(("shuffle"+"4" + pkpkid + pkpkindex).toByteArray())
                while (received==0)
                {

                }
                var sendBuffer = "";
                received = 0;
                for (i in 0..999) {
                    var encoded = m1[i];
                    //encoded = ECC.ElPartDec(E, B, encoded, myGroupPrivateKey?.get(myGroupID))
                    if (i == 0) {
                        messageToSend = messageToSend + (("4" + pkpkid) + pkpkindex + encoded.contentToString())
                        sendBuffer+=(("4" + pkpkid) + pkpkindex + encoded.contentToString())
                        //outputStream.write((("4" + pkpkid) + pkpkindex + encoded.contentToString()).toByteArray())
                    } else
                    {
                        messageToSend = messageToSend  + encoded.contentToString()
                        if(i==999) {
                            sendBuffer+=(encoded.contentToString() + '!');
                            //outputStream.write((encoded.contentToString() + '!').toByteArray())
                        }
                        else {
                            sendBuffer+=(encoded.contentToString())
                            //outputStream.write((encoded.contentToString()).toByteArray())
                        }
                    }
                    if(i%1==0)
                    {
                        outputStream.write((sendBuffer).toByteArray())
                        sendBuffer = "";
                        //if(i==999)
                        while (received==0)
                        {

                        }
                        received = 0;
                    }
                    //outputStream.flush()
                }
                outputStream.write("shuffle".toByteArray())
                while (received==0)
                {

                }
                received = 0;
                //Log.d("shenshenshuffleMessage", messageToSend)
                messageToSend = ""
                sendBuffer = "";
                for (i in 0..999) {
                    var encoded = m2[i]
                    //encoded = ECC.ElPartDec(E, B, encoded, myGroupPrivateKey?.get(myGroupID))
                    var indexSend = ""
                    if (i < 10)
                        indexSend += " "
                    indexSend += i.toString()
                    if (i == 0) {
                        sendBuffer+=(("4" + pkpkid) + pkpkindex + encoded.contentToString())
                        messageToSend = messageToSend + (("4" + pkpkid) + pkpkindex + encoded.contentToString())
                        //outputStream.write((("4" + pkpkid) + pkpkindex + encoded.contentToString()).toByteArray())
                    } else
                    {
                        messageToSend = messageToSend  + encoded.contentToString()
                        if(i==999) {
                            sendBuffer+=(encoded.contentToString() + '!');
                            //outputStream.write((encoded.contentToString() + '!').toByteArray())
                        }
                        else {
                            sendBuffer+=(encoded.contentToString());
                            //outputStream.write((encoded.contentToString()).toByteArray())
                        }
                    }
                    if(i%1==0)
                    {
                        outputStream.write((sendBuffer).toByteArray())
                        sendBuffer = "";
                        //if(i==999)
                        while (received==0)
                        {

                        }
                        received = 0;
                    }
                    //outputStream.flush()
                }
                //outputStream.write("!".toByteArray())
                //Log.d("shenshenshuffleMessage", messageToSend)
            } else if (message.contains("sendDecryptMessages")) {
                var messageToSend = "";
                var pkidtosend = message[19].toString().toInt()
                var indextosend = message[20].toString().toInt()
                val outputStream: OutputStream;
                if (myGroupIndex == 0) {
                    outputStream = bluetoothSockets[indextosend - 1].outputStream;
                } else
                    outputStream = socket.outputStream
                outputStream.write(("dec"+"5" + pkidtosend + indextosend).toByteArray())
                while (received==0)
                {

                }
                var sendBuffer = "";
                received = 0;
                for (i in 0..999) {
                    var encoded = m1[i]
                    //encoded = ECC.ElPartDec(E, B, encoded, myGroupPrivateKey?.get(myGroupID))
                    messageToSend = messageToSend + encoded.contentToString()
                    if (i == 0) {
                        sendBuffer+=(("5" + pkidtosend) + indextosend + encoded.contentToString())
                        //outputStream.write((("5" + pkidtosend) + indextosend + encoded.contentToString()).toByteArray())
                    }
                    else if(i==999) {
                        sendBuffer+=(encoded.contentToString()+'!')
                    } else{
                        sendBuffer+=(encoded.contentToString())
                        //outputStream.write((encoded.contentToString()).toByteArray())
                    }
                    //outputStream.flush()
                    if(i%1==0)
                    {
                        outputStream.write((sendBuffer).toByteArray())
                        sendBuffer = "";
                        //if(i==999)
                        while (received==0)
                        {

                        }
                        received = 0;
                    }
                }
                messageToSend = ""
                //outputStream.write("!".toByteArray())
            } else if (setUpStage == 1) {
                var sendString = "2" + myGroupIndex.toString();
                for (i in 0..numMember[myGroupID] - 1) {
                    sendString += collectedPublicKey[myGroupNum * i + myGroupIndex].toString()
                }
                if (myGroupIndex == 0) {
                    for (k in 0..connectedDeviceCnt - 1) {
                        val outputStream: OutputStream =
                            bluetoothSockets[k].outputStream
                        outputStream.write(sendString.toByteArray())
                    }
                } else {
                    val outputStream: OutputStream = socket.outputStream
                    //should encrypt for each user but simplified here
                    outputStream.write(sendString.toByteArray())
                }
                Log.d("BluetoothRepository", "Sent message: ${message}")
                setUpStage = 2;
            } else if (setUpStage == 2) {
                if (myGroupIndex == 0) {
                    for (k in 0..connectedDeviceCnt - 1) {
                        val outputStream: OutputStream =
                            bluetoothSockets[k].outputStream
                        outputStream.write(("3" + myGroupIndex.toString()).toByteArray())
                    }
                } else {
                    val outputStream: OutputStream = socket.outputStream
                    //should encrypt for each user but simplified here
                    outputStream.write(("3" + myGroupIndex.toString()).toByteArray())
                }
                Log.d("BluetoothRepository", "Sent message: ${message}")
                setUpStage = 4;
            } else if (setUpStage == 3) //generate new message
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
            } else if (setUpStage == 4) //generate 100 message to shuffle for each public key
            {
                //Log.d("shuffleMessage", "generate messages")
                var newmessages: ArrayList<BigInteger> = ArrayList<BigInteger>();
                for (i in 0..999) {
                    val m = ECC.randomBigInteger().mod(maxM)
                    newmessages.add(m)
                }
                for (pkid in 0..myGroupNum - 1) {
                    if (pkid == myGroupIndex)
                        continue;
                    if (myGroupIndex != 0)
                        continue;
                    var messageToSend = "";
                    val outputStream: OutputStream = bluetoothSockets[pkid - 1].outputStream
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
                        if (i == 0) {
                            if (pkid == myGroupIndex)
                                outputStream.write(
                                    ("4" + pkid.toString() + (myGroupIndex + 1).mod(
                                        myGroupNum
                                    )
                                        .toString() + indexSend + encoded.contentToString()).toByteArray()
                                )
                            else
                                outputStream.write(("4" + pkid.toString() + (pkid).toString() + indexSend + encoded.contentToString()).toByteArray())
                        } else
                            outputStream.write((encoded.contentToString()).toByteArray())
                        //outputStream.flush()
                    }
                    messageToSend = ""
                    outputStream.write("!".toByteArray())
                    for (i in 0..100)
                        outputStream.write("?".toByteArray())
                    //Log.d("shuffleMessage", messageToSend)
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
                        if (i == 0) {
                            if (pkid == myGroupIndex)
                                outputStream.write(
                                    ("4" + pkid.toString() + (myGroupIndex + 1).mod(
                                        myGroupNum
                                    )
                                        .toString() + indexSend + encoded.contentToString()).toByteArray()
                                )
                            else
                                outputStream.write(("4" + pkid.toString() + (pkid).toString() + indexSend + encoded.contentToString()).toByteArray())
                        } else
                            outputStream.write((encoded.contentToString()).toByteArray())
                        //outputStream.flush()
                    }
                    outputStream.write("!".toByteArray())
                    //Log.d("shuffleMessage", messageToSend)
                    //break;
                }
                setUpStage = 5
            } else if (setUpStage == 5) //send 100 messages to decrypt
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
            } else if (setUpStage == 6) //re-encrypt message
            {

            } else {
                val outputStream: OutputStream = socket.outputStream
                outputStream.write(("9" + message).toByteArray())
                Log.d("BluetoothRepository", "Sent message: ${message}")
            }
            mutexSending.unlock();
        }
    }
    fun send(ipAddress: String, fileUri: Uri) {
        val job = fileSenderJob
        if (job != null && job.isActive) {
            return
        }
        fileSenderJob = viewModelScope.launch {
            withContext(context = Dispatchers.IO) {
                //_fileTransferViewState.emit(value = FileTransferViewState.Idle)
                var outputStream: OutputStream? = null
                var objectOutputStream: ObjectOutputStream? = null
                var fileInputStream: FileInputStream? = null
                try {
                    val cacheFile =
                        saveFileToCacheDir(context = getApplication(), fileUri = fileUri)
                    val fileTransfer = FileTransfer(fileName = cacheFile.name)
                    //_fileTransferViewState.emit(value = FileTransferViewState.Connecting)
                    log {
                        "待发送的文件: $fileTransfer"
                    }
                    log {
                        "开启 Socket"
                    }
                    socket = Socket()
                    socket!!.bind(null)
                    log {
                        "socket connect，如果十五秒内未连接成功则放弃"
                    }
                    socket!!.connect(InetSocketAddress(ipAddress, port), 1500000)
                    //_fileTransferViewState.emit(value = FileTransferViewState.Receiving)
                    log {
                        "连接成功，开始传输文件"
                    }
                    while (initialized) {
                        val buffer2 = ByteArray(1024 * 1024)
                        var input = socket!!.getInputStream()
                        var startCurrentTime: Date = Calendar.getInstance().getTime()
                        while(input.available()==0)
                        {
                            val endCurrentTime: Date = Calendar.getInstance().getTime()
                            if(endCurrentTime.time.minus(startCurrentTime.time).compareTo(100)>0) {
                                startCurrentTime = Calendar.getInstance().getTime()
                                port++;
                                socket = Socket()
                                socket!!.bind(null)
                                socket!!.connect(InetSocketAddress(ipAddress, port), 150000)
                                input = socket!!.getInputStream()
                                Log.d("shenshen", "input port change to : " + port.toString())
                            }

                        }
                        val length2 = input.read(buffer2)
                        var str2 = String(buffer2, 0, length2).trim()
                        //Log.d("shenshen", "input: " + str2.toString())
                        if(str2=="1")
                        {
                            initialized = false;
                            break
                        }
                    }
                    myGroupIndex = port-oldport
                    connectedDeviceCnt = socketCnt;
                    numMember[myGroupID] = socketCnt;
                    myGroupNum = socketCnt;
                    var input = socket.getInputStream()
                    log{"my index " + myGroupIndex}
                    while (true) {
                        val buffer = ByteArray(1024 * 1024)
                        var bytes = input.read(buffer)
                        if (bytes > 0) {
                            var incomingMessage = String(buffer, 0, bytes).trim()
                            if(incomingMessage[0]=='?'&&incomingMessage[incomingMessage.length-1]=='?')
                                continue;
                            if(incomingMessage.contains("received"))
                            {
                                received = 1;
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
                            //log{incomingMessage}
                            //continue;
                            if (incomingMessage.isNotBlank()) {
                                if (incomingMessage[0]=='1'||current_stage==1) {
                                    var finished = 0;
                                    if(initialized2==0)
                                    {
                                        if (collectedShares.size < 100) {
                                            for (i in 0..99) {
                                                collectedShares.add(arrayOf(BigInteger((i + 1).toString())))
                                                myGroupPublicKey.add(Point(BigInteger("0"),BigInteger("0"),0))
                                                myGroupPrivateKey.add(BigInteger((i).toString()))
                                                groupPrivateKey.add(BigInteger((i).toString()))
                                            }
                                        }
                                    }
                                    if(current_stage==-1)
                                    {
                                        messageString = "";
                                        current_stage = 1;
                                        messageString+=incomingMessage
                                    }
                                    else if(current_stage==1)
                                    {
                                        messageString+=incomingMessage
                                    }
                                    if(incomingMessage.contains("?", ignoreCase = true))
                                    {
                                        finished = 1;
                                        messageString = messageString.substring(0,messageString.length-1)
                                        current_stage = -1
                                    }
                                    if(finished==1) {
                                        //log{messageString}
                                        var parts = messageString.split('!')
                                        for (i in 0..parts.size-1)
                                        {
                                            Log.d("BluetoothRepository",parts[i])
                                        }
                                        var memberIndex = messageString[1].toString().toInt();
                                        for (i in 0..myGroupNum - 1) {
                                            //Log.d("1plainmessage ", i.toString())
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
                                            Log.d(
                                                "BluetoothRepository",
                                                "set : " + (myGroupNum * arrayIndex + memberIndex).toString()+" "+incomingArray.contentToString()
                                            )
                                            //log{collectedShares[myGroupNum*arrayIndex+memberIndex].contentToString()}
                                        }
                                        //myGroupNum = max(myGroupNum,arrayIndex+1)
                                        //log(collectedShares[myGroupNum*arrayIndex+memberIndex].contentToString())
                                        if (myGroupIndex == 0) {
                                            messageString = messageString
                                            previousSender = memberIndex - 1;
                                            sendMessage("sendtoall",ArrayList<Array<Point>>(),ArrayList<Array<Point>>(),0,0, Random.nextInt(0, 99999999))
                                        } else {
                                            if (initialized2 == 0) {
                                                //sendMessage("init")
                                            }
                                        }
                                    }
                                }
                                else if(incomingMessage[0]=='2'&&current_stage==-1)
                                {
                                    messageString = incomingMessage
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
                                        sendMessage("sendtoall",ArrayList<Array<Point>>(),ArrayList<Array<Point>>(),0,0,Random.nextInt(0, 99999999))
                                    }

                                }
                                else if(incomingMessage[0]=='3'&&current_stage==-1)
                                {
                                    if (myGroupPrivateKey.size< 100 ||groupPrivateKey.size< 100) {
                                        for (i in 0..99) {
                                            myGroupPrivateKey.add(BigInteger((i).toString()))
                                            groupPrivateKey.add(BigInteger((i).toString()))
                                        }
                                    }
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
                                            tempShre =  collectedShares[i+k*myGroupNum][0]+collectedShares[i+k*myGroupNum][1]
                                            for(j in 2..myGroupNum-1)
                                            {
                                                tempShre+=collectedShares[i+k*myGroupNum][j]
                                            }
                                            //log{"received shares " +k +" " +i+" "+collectedShares[myGroupNum * i + k].contentToString()}
                                            //log{"mygroupprivatekey "+i+" "+groupPrivateKey[i].toString()}
                                            //log{"private key "+i+" "+k+" "+myGroupPrivateKey[i].toString()}
                                        }
                                    }

                                }
                                //else if((incomingMessage[0]=='4'&&current_stage==-1))
                                else if((incomingMessage.contains("shuffle")))
                                {
                                    //Log.d("shenyuyu",incomingMessage)
                                    //if(current_stage==-1&&roundCnt==0)
                                    if(roundCnt==0)
                                    {
                                        //mutexReceiving.lock();
                                        //locked = 1;
                                        messageString = "";
                                        messageString2 = "";
                                    }
                                    current_stage = 4;

                                    //Log.d("received plaintext",incomingMessage)
                                    //socket.getOutputStream().write("received".toByteArray())
                                    socket.getOutputStream().write("received".toByteArray())
                                }
                                else if(current_stage==4)
                                {
                                    //Log.d("shenyuyu",incomingMessage)
                                    if(roundCnt==0)
                                        messageString+=incomingMessage
                                    else
                                        messageString2+=incomingMessage
                                    if(incomingMessage.contains("!", ignoreCase = true)) {
                                        current_stage = -1
                                    }
                                    socket.getOutputStream().write("received".toByteArray())
                                    //log("11111"+messageString)o
                                    //log("22222"+messageString2)
                                    if(incomingMessage.contains("!", ignoreCase = true))
                                    {
                                        //socket.getOutputStream().write("received".toByteArray())
                                        //Log.d("plainmessage "+roundCnt+"",messageString)
                                        //Log.d("plainmessage2 "+roundCnt+" ",messageString2)
                                        //log{messageString}
                                        //log{messageString2}
                                        //log(""+messageString)
                                        if(roundCnt==1)
                                        {
                                            //locked = 0;
                                            //mutexReceiving.unlock()
                                            var parts = messageString.split(',','=')
                                            var parts2 = messageString2.split(',','=')
                                            var mmessages = ArrayList<Array<Point>>();
                                            var mmessages2 = ArrayList<Array<Point>>();
                                            var pkid = messageString[1].toString().toInt()
                                            var currentIndex = (messageString[2].toString().toInt())
                                            //Log.d("shenshen","pkid "+pkid+" index "+currentIndex+" my index "+myGroupIndex)
                                            log{"pkid "+pkid+" index "+currentIndex+" my index "+myGroupIndex}
                                            //log(messageString)
                                            if(true) {
                                                log{myGroupID.toString()+" shuffle messages "+pkid.toString()}
                                                for (i in 0..999) {
                                                    //Log.d("shenshen1"+i,parts[1 + 11 * i]+" "+i+" "+parts[3 + 11 * i])
                                                    //Log.d("shenshen2"+i,parts[7 + 11 * i]+"  "+i+" "+parts[9 + 11 * i])
                                                    //Log.d("shenshen1"+i,parts2[1 + 11 * i]+" "+i+" "+parts2[3 + 11 * i])
                                                    //Log.d("shenshen2"+i,parts2[7 + 11 * i]+"  "+i+" "+parts2[9 + 11 * i])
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
                                                    mmessages.add(
                                                        arrayOf(
                                                            receivedCipher1,
                                                            receivedCipher2
                                                        )
                                                    )
                                                    mmessages2.add(
                                                        arrayOf(
                                                            receivedCipher3,
                                                            receivedCipher4
                                                        )
                                                    )
                                                }
                                                //log(messages[0].contentToString())
                                                messageString = ""
                                                messageString2 = ""
                                                var pkidtosend = pkid;
                                                var indextosend = currentIndex
                                                if(currentIndex==myGroupIndex) {

                                                    mmessages = MultithreadElGamalShuffle(
                                                        E,
                                                        B,
                                                        mmessages,
                                                        myGroupPublicKey[pkid]
                                                    )
                                                    mmessages2 = MultithreadElGamalShuffle(
                                                        E,
                                                        B,
                                                        mmessages2,
                                                        myGroupPublicKey[pkid]
                                                    )


                                                    indextosend = (currentIndex+1)%myGroupNum;
                                                    if((currentIndex+1)%myGroupNum==pkid)
                                                    {
                                                        //Log.d("shenshen",pkid.toString()+" shuffle successed")
                                                        log{pkid.toString()+" shuffle successed"}
                                                        //send message to decrypt
                                                        for(i in 0..999) {
                                                            mmessages[i][0] = E.sum(mmessages[i][0], mmessages2[i][0])
                                                            mmessages[i][1] = E.sum(mmessages[i][1], mmessages2[i][1])
                                                        }
                                                        //finished shuffle ask every party to decrypt
                                                        indextosend = pkidtosend
                                                        viewModelScope.launch(context = Dispatchers.IO) {
                                                            sendMessage("sendDecryptMessages"+pkid+pkid,mmessages,mmessages2,pkidtosend,indextosend,Random.nextInt(0, 99999999))
                                                        }
                                                    }
                                                    else
                                                    {
                                                        log{pkid.toString()+" shuffle next to "+(currentIndex+1)%myGroupNum}
                                                        viewModelScope.launch(context = Dispatchers.IO) {
                                                            sendMessage("sendShuffledMessages",mmessages,mmessages2,pkidtosend,(currentIndex+1)%myGroupNum,Random.nextInt(0, 99999999))
                                                        }
                                                    }
                                                }
                                                else if(myGroupIndex==0)
                                                {
                                                    viewModelScope.launch(context = Dispatchers.IO) {
                                                        sendMessage("sendShuffledMessages",mmessages,mmessages2,pkidtosend,indextosend,Random.nextInt(0, 99999999))
                                                    }
                                                }
                                            }
                                        }
                                        roundCnt = 1-roundCnt;
                                    }
                                }
                                else if((incomingMessage.contains("dec")))
                                {
                                    messageString = ""
                                    current_stage = 5;
                                    //if(current_stage==-1&&roundCnt==0)
                                    //socket.getOutputStream().write("received".toByteArray())
                                    for(i in 0..incomingMessage.length)
                                    {
                                        if(incomingMessage[i]=='d'&&incomingMessage[i+1]=='e'&&incomingMessage[i+2]=='c')
                                        {
                                            messageString+=incomingMessage.substring(i+3,incomingMessage.length)
                                            break;
                                        }
                                    }
                                    //locked = 1;
                                    //mutexReceiving.lock()
                                    socket.getOutputStream().write("received".toByteArray())
                                    //Log.d("received plaintext",incomingMessage)
                                }
                                else if(current_stage==5)
                                {
                                    messageString+=incomingMessage
                                    socket.getOutputStream().write("received".toByteArray())
                                    if(incomingMessage.contains("!", ignoreCase = true))
                                        current_stage = -1
                                    if(incomingMessage.contains("!", ignoreCase = true))
                                    {
                                        //locked = 0;
                                        //mutexReceiving.unlock()
                                        //socket.getOutputStream().write("received".toByteArray())
                                        //Log.d("plainmessage "+"",messageString)
                                        var parts = messageString.split(',','=')
                                        var mmessages = ArrayList<Array<Point>>();
                                        var pkid = messageString[1].toString().toInt()
                                        var currentIndex = (messageString[2].toString().toInt())
                                        //Log.d("shenshen","pkid "+pkid+" index "+currentIndex+" my index "+myGroupIndex)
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
                                                            mmessages.add(pl1)
                                                        }
                                                    }
                                            }
                                            value.await()

                                             */
                                            val value = viewModelScope.async {
                                                for (i in 0..999) {
                                                    //Log.d("shenshen",parts[1 + 11 * i]+" "+i+" "+parts[3 + 11 * i])
                                                    //Log.d("shenshen2",parts[7 + 11 * i]+"  "+i+" "+parts[9 + 11 * i])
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
                                                            mmessages.add(pl1)
                                                        }
                                                    }
                                                }
                                            }
                                            value.await()

                                            var pkidtosend = pkid;
                                            var indextosend = (currentIndex+1)%myGroupNum;
                                            if((currentIndex+1)%myGroupNum==pkid)
                                            {
                                                Log.d("shenshen",pkid.toString()+" decrypt successed")
                                                log{pkid.toString()+" decrypt successed"}
                                                //send message to decrypt
                                                //sendMessage("sendDecryptMessages")
                                            }
                                            else
                                            {
                                                sendMessage("sendDecryptMessages"+pkid+indextosend,mmessages,mmessages,pkidtosend,indextosend,Random.nextInt(0, 99999999))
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
                                                mmessages.add(arrayOf(
                                                    (receivedCipher1),
                                                    (receivedCipher2)
                                                ))
                                            }
                                            var pkidtosend = pkid;
                                            var indextosend = (currentIndex);
                                            sendMessage("sendDecryptMessages"+pkid+indextosend,mmessages,mmessages,pkidtosend,indextosend,Random.nextInt(0, 99999999))
                                        }
                                    }
                                }
                                else if(incomingMessage[0]=='6'&&current_stage==-1)
                                {
                                    incomingMessage = incomingMessage.substring(1,incomingMessage.length)
                                    log{"wrong content"}
                                }
                                else if(incomingMessage[0]=='7'&&current_stage==-1)
                                {
                                    incomingMessage = incomingMessage.substring(1,incomingMessage.length)
                                    log{"wrong content"}
                                }
                                else if(incomingMessage[0]=='9'&&current_stage==-1)
                                {
                                    incomingMessage = incomingMessage.substring(1,incomingMessage.length)
                                    log{"wrong content"}
                                }
                            }

                        }
                    }
                    /*
                    outputStream = socket!!.getOutputStream()
                    objectOutputStream = ObjectOutputStream(outputStream)
                    objectOutputStream.writeObject(fileTransfer)
                    fileInputStream = FileInputStream(cacheFile)
                    var length: Int
                    while (true) {
                        length = fileInputStream.read(buffer)
                        if (length > 0) {
                            outputStream.write(buffer, 0, length)
                        } else {
                            break
                        }
                        log {
                            "正在传输文件，length : $length"
                        }
                    }
                     */
                    //_fileTransferViewState.emit(value = FileTransferViewState.Success(file = cacheFile))
                } catch (throwable: Throwable) {
                    throwable.printStackTrace()
                    log {
                        "抛出异常: " + throwable.message
                    }
                    _fileTransferViewState.emit(value = FileTransferViewState.Failed(throwable = throwable))
                } finally {
                    fileInputStream?.close()
                    //outputStream?.close()
                    //objectOutputStream?.close()
                    //socket?.close()
                }
            }
        }
    }

    private suspend fun saveFileToCacheDir(context: Context, fileUri: Uri): File {
        return withContext(context = Dispatchers.IO) {
            val documentFile = DocumentFile.fromSingleUri(context, fileUri)
                ?: throw NullPointerException("fileName for given input Uri is null")
            val fileName = documentFile.name
            val outputFile =
                File(context.cacheDir, Random.nextInt(1, 200).toString() + "_" + fileName)
            if (outputFile.exists()) {
                outputFile.delete()
            }
            outputFile.createNewFile()
            val outputFileUri = Uri.fromFile(outputFile)
            copyFile(context, fileUri, outputFileUri)
            return@withContext outputFile
        }
    }

    private suspend fun copyFile(context: Context, inputUri: Uri, outputUri: Uri) {
        withContext(context = Dispatchers.IO) {
            val inputStream = context.contentResolver.openInputStream(inputUri)
                ?: throw NullPointerException("InputStream for given input Uri is null")
            val outputStream = FileOutputStream(outputUri.toFile())
            val buffer = ByteArray(1024)
            var length: Int
            while (true) {
                length = inputStream.read(buffer)
                if (length > 0) {
                    outputStream.write(buffer, 0, length)
                } else {
                    break
                }
            }
            inputStream.close()
            outputStream.close()
        }
    }
    fun stringToBigIntegerArray(input: String): Array<BigInteger> {
        var temp = input.substring(1,input.length-1)
        // Split the string by a delimiter (e.g., space or comma) and convert to BigInteger
        return temp.split(",")  // Change the delimiter as needed (e.g., "," or " ")
            .map { BigInteger(it.trim()) }  // Convert each part to BigInteger
            .toTypedArray()  // Convert the list to an array
    }
    private suspend fun log(log: () -> Any) {
        _log.emit(value = log().toString())
    }

}